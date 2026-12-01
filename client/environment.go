// Copyright 2026 Sensive, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sensiveclient

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	taxonomyv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/taxonomy/v1"
)

// Mode is what the client does with a check: SENSIVE_MODE.
type Mode string

const (
	// ModeEnforced sends the check and waits for the decision.
	ModeEnforced Mode = "ENFORCED"
	// ModeLogOnly sends the check in the background and returns ALLOW.
	ModeLogOnly Mode = "LOG_ONLY"
	// ModeDisabled sends nothing and returns ALLOW.
	ModeDisabled Mode = "DISABLED"
)

// The variables every Sensive SDK reads (README.md, "Configuration").
const (
	envDACURL         = "SENSIVE_DAC_URL"
	envEnvironment    = "SENSIVE_ENVIRONMENT"
	envTimeout        = "SENSIVE_TIMEOUT_MS"
	envMode           = "SENSIVE_MODE"
	envIdentitySource = "SENSIVE_SERVICE_IDENTITY_SOURCE"
)

const defaultTimeout = 5000 * time.Millisecond

// ConfigError is an environment the client cannot read: the variable, and
// what is wrong with it.
type ConfigError struct {
	Variable string
	Problem  string
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("sensive: %s %s", e.Variable, e.Problem)
}

// settings is what the client reads from the environment. In DISABLED
// mode it is the mode alone.
type settings struct {
	mode        Mode
	dacURL      string
	target      string // the URL's host and port, which gRPC calls
	secure      bool   // whether the URL asks for TLS
	environment taxonomyv1.Environment_Value
	timeout     time.Duration
	source      identitySource
}

// The identity sources that are not a platform: a file, or none.
const (
	sourceFile = "file"
	sourceNone = "none"
)

// noToken says why a check carries no credential.
type noToken string

const (
	// noTokenSet: SENSIVE_SERVICE_IDENTITY_SOURCE is none.
	noTokenSet noToken = "set"
	// noTokenUndetected: it is unset, with no Sensive token file, and the
	// service runs on none of the platforms it passes to FromEnv.
	noTokenUndetected noToken = "undetected"
	// noTokenKubernetes: it is unset on Kubernetes, with no Sensive token
	// file and no platform identity of the pod's own.
	noTokenKubernetes noToken = "kubernetes"
	// noTokenAmbiguous: it is unset, and the service seems to run on more
	// than one of the platforms it passes to FromEnv.
	noTokenAmbiguous noToken = "ambiguous"
	// noTokenHTTP: it is unset, a source was detected, and the checker is
	// plain http to a host that is not a loopback address.
	noTokenHTTP noToken = "http"
)

// identitySource is where the client gets the token a check carries:
// SENSIVE_SERVICE_IDENTITY_SOURCE, or, where it is unset, the platform the
// service runs on. The token's audience is the checker's origin.
type identitySource struct {
	// kind is sourceFile, sourceNone, or the platform's name.
	kind     string
	path     string   // a file's
	platform Platform // a platform's
	audience string
	// detected says why the source was detected, and is set only where
	// SENSIVE_SERVICE_IDENTITY_SOURCE is unset: a detected source that gets
	// no token leaves the check without one, where a named source fails it.
	detected string
	reason   noToken // why there is none, for sourceNone
}

// sensiveTokenFile is where a pod mounts the token a check carries, when
// SENSIVE_SERVICE_IDENTITY_SOURCE is unset: a projected service-account
// token for the checker's origin, or the JWT-SVID SPIRE's helper writes.
const sensiveTokenFile = "/var/run/secrets/sensive.ai/serviceaccount/token"

// settingsFrom reads the settings from an environment, as os.LookupEnv
// does: each value trimmed, an empty one unset, and every value spelled
// exactly as the contract lists it. A value it cannot read is a
// ConfigError naming the variable; a default never stands in for one.
// SENSIVE_SERVICE_IDENTITY_SOURCE names a file, none, or one of the
// identity's platforms; where it is unset, the identity source is detected
// among the identity's platforms, from the environment and the host's
// files, read through read.
func settingsFrom(lookup func(string) (string, bool), identity Identity, read func(path string) (string, bool)) (settings, error) {
	value := func(name string) string {
		v, _ := lookup(name)
		return strings.TrimSpace(v)
	}
	refuse := func(name, format string, args ...any) (settings, error) {
		return settings{}, &ConfigError{Variable: name, Problem: fmt.Sprintf(format, args...)}
	}

	s := settings{mode: ModeEnforced}
	switch v := value(envMode); Mode(v) {
	case "":
	case ModeEnforced, ModeLogOnly, ModeDisabled:
		s.mode = Mode(v)
	default:
		return refuse(envMode, "is %q, want ENFORCED, LOG_ONLY or DISABLED", v)
	}
	if s.mode == ModeDisabled {
		return s, nil
	}

	s.dacURL = value(envDACURL)
	if s.dacURL == "" {
		return refuse(envDACURL, "is not set")
	}
	checker, err := url.Parse(s.dacURL)
	if err == nil {
		s.target, s.secure, err = targetOf(checker)
	}
	if err != nil {
		return refuse(envDACURL, "is %q: %v", s.dacURL, err)
	}

	s.environment = taxonomyv1.Environment_PRODUCTION_DATA
	switch v := value(envEnvironment); v {
	case "":
	case taxonomyv1.Environment_PRODUCTION_DATA.String(), taxonomyv1.Environment_TEST_DATA.String():
		s.environment = taxonomyv1.Environment_Value(taxonomyv1.Environment_Value_value[v])
	default:
		return refuse(envEnvironment, "is %q, want PRODUCTION_DATA or TEST_DATA", v)
	}

	s.timeout = defaultTimeout
	if v := value(envTimeout); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil || !isDigits(v) || ms <= 0 {
			return refuse(envTimeout, "is %q, want a whole number of milliseconds greater than zero", v)
		}
		s.timeout = time.Duration(ms) * time.Millisecond
	}

	host := host{getenv: value, readFile: read}
	source, problem := identitySourceFrom(value(envIdentitySource), checker, identity, host)
	if problem != "" {
		return refuse(envIdentitySource, "%s", problem)
	}
	s.source = source
	return s, nil
}

// host is the Host detection reads: the environment as settingsFrom reads
// it, and the files read reads.
type host struct {
	getenv   func(string) string
	readFile func(string) (string, bool)
}

func (h host) Getenv(name string) string           { return h.getenv(name) }
func (h host) ReadFile(path string) (string, bool) { return h.readFile(path) }

// identitySourceFrom is the identity source SENSIVE_SERVICE_IDENTITY_SOURCE
// names, for the checker at checker, or the one detected among the
// identity's platforms where it is unset; or the problem with what it
// names. A token goes only over https, or to a loopback address: a named
// source with an http checker elsewhere is refused, and a detected one is
// no token.
func identitySourceFrom(text string, checker *url.URL, identity Identity, h Host) (identitySource, string) {
	plainHTTP := checker.Scheme == "http" && !isLoopback(checker.Hostname())
	path, isFile := strings.CutPrefix(text, sourceFile+":")
	var source identitySource
	switch {
	case text == "":
		source = detect(identity, h)
		if plainHTTP && source.kind != sourceNone {
			source = identitySource{kind: sourceNone, reason: noTokenHTTP}
		}
	case text == sourceNone:
		source = identitySource{kind: sourceNone, reason: noTokenSet}
	case isFile && path != "":
		source = identitySource{kind: sourceFile, path: path}
	default:
		i := slices.IndexFunc(identity.platforms, func(p Platform) bool { return p.Name == text })
		if i < 0 {
			return identitySource{}, fmt.Sprintf("is %q, want file:<path> or none, or one of the platforms the service passes to FromEnv (%s), or unset to detect one",
				text, strings.Join(identity.names(), ", "))
		}
		source = identitySource{kind: text, platform: identity.platforms[i]}
	}
	if text != "" && source.kind != sourceNone && plainHTTP {
		return identitySource{}, fmt.Sprintf("is set, and %s is http to %s: a token goes only over https, or to a loopback address", envDACURL, checker.Hostname())
	}
	source.audience = originOf(checker)
	return source, ""
}

// detect is the identity source where SENSIVE_SERVICE_IDENTITY_SOURCE is
// unset, found without the network. The Sensive token file, which a pod
// mounts, comes first; then, of the identity's platforms, the one whose
// Detect says the service runs on it: none where none does, or where more
// than one does. On Kubernetes a platform answers only for an identity of
// the pod's own, never the node's.
func detect(identity Identity, h Host) identitySource {
	if _, ok := h.ReadFile(sensiveTokenFile); ok {
		return identitySource{kind: sourceFile, path: sensiveTokenFile, detected: sensiveTokenFile + " is there"}
	}
	var inPlay []identitySource
	for _, p := range identity.platforms {
		if why := p.Detect(h); why != "" {
			inPlay = append(inPlay, identitySource{kind: p.Name, platform: p, detected: why})
		}
	}
	switch {
	case len(inPlay) == 1:
		return inPlay[0]
	case len(inPlay) > 1:
		return identitySource{kind: sourceNone, reason: noTokenAmbiguous}
	case h.Getenv("KUBERNETES_SERVICE_HOST") != "":
		return identitySource{kind: sourceNone, reason: noTokenKubernetes}
	default:
		return identitySource{kind: sourceNone, reason: noTokenUndetected}
	}
}

// noCredential is what a check carries without the service's token.
const noCredential = "checks carry no credential, which a deployment admits only while it accepts checks without one"

// describe is what the client's log says of where a check's token comes
// from, never the token, and what it warns of: checks that will carry no
// token where the service may expect one.
func (s identitySource) describe() (said, warning string) {
	switch s.reason {
	case noTokenSet:
		return "no token (" + envIdentitySource + " is none)", ""
	case noTokenUndetected:
		return "no token (no Sensive token file, and none of the platforms passed to FromEnv)", ""
	case noTokenKubernetes:
		return "no token (Kubernetes, with no Sensive token file)",
			fmt.Sprintf("on Kubernetes, with no token at %s: %s. Mount a projected service-account token there whose audience is %s, name the source in %s, or set it to none",
				sensiveTokenFile, noCredential, s.audience, envIdentitySource)
	case noTokenAmbiguous:
		return "no token (more than one of the platforms passed to FromEnv)",
			fmt.Sprintf("the service looks to run on more than one of the platforms it passes to FromEnv, so which one checks carry is the service's to say: %s. Name it in %s, or set it to none",
				noCredential, envIdentitySource)
	case noTokenHTTP:
		return "no token (the checker is plain http)",
			fmt.Sprintf("a token source was detected, but the checker, %s, is plain http, and a token goes only over https or to a loopback address: %s. Set %s=none to say so",
				s.audience, noCredential, envIdentitySource)
	}
	name := s.kind
	if s.kind == sourceFile {
		name = s.path
	}
	said = "a token from " + name
	if s.detected != "" {
		said += " (detected: " + s.detected + ")"
	}
	return said, ""
}

// readHostFile reads one of the host's files that detection reads: a
// regular file, no more than a token may hold.
func readHostFile(path string) (string, bool) {
	text, err := readBounded(path)
	return text, err == nil
}

// originOf is a URL's origin: its scheme, host and port, the port left out
// where it is the scheme's default.
func originOf(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return u.Scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host
}

// isLoopback reports whether a host is a loopback address: localhost,
// 127.0.0.0/8 or ::1.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isDigits reports whether text is decimal digits and nothing else, so a
// sign or a unit is refused.
func isDigits(text string) bool {
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return text != ""
}

// targetOf is the gRPC target a checker URL names, its host and port, and
// whether the URL asks for TLS. The checker serves the same methods over
// gRPC on the URL's host as under its path.
func targetOf(u *url.URL) (target string, secure bool, err error) {
	port := u.Port()
	switch u.Scheme {
	case "https":
		secure = true
		if port == "" {
			port = "443"
		}
	case "http":
		if port == "" {
			port = "80"
		}
	default:
		return "", false, fmt.Errorf("the scheme is not https or http")
	}
	if u.Hostname() == "" {
		return "", false, fmt.Errorf("it names no host")
	}
	return net.JoinHostPort(u.Hostname(), port), secure, nil
}

// logAttrs is what the client logs once it is configured: the mode, and
// unless it is DISABLED, the checker, the environment, the timeout and
// where its token comes from, never a token.
func (s settings) logAttrs() []any {
	if s.mode == ModeDisabled {
		return []any{slog.String("mode", string(s.mode))}
	}
	credential, _ := s.source.describe()
	return []any{
		slog.String("mode", string(s.mode)),
		slog.String("dac_url", s.dacURL),
		slog.String("environment", s.environment.String()),
		slog.Int64("timeout_ms", s.timeout.Milliseconds()),
		slog.String("credential", credential),
	}
}
