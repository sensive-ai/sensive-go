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
	envDACURL      = "SENSIVE_DAC_URL"
	envEnvironment = "SENSIVE_ENVIRONMENT"
	envTimeout     = "SENSIVE_TIMEOUT_MS"
	envMode        = "SENSIVE_MODE"
	envTokenSource = "SENSIVE_SERVICE_IDENTITY_SOURCE"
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

// The kinds of identity source: a file, a platform's, or none.
const (
	sourceFile = "file"
	sourceAWS  = "aws"
	sourceGCP  = "gcp"
	sourceNone = "none"
)

// noToken says why a check carries no credential.
type noToken string

const (
	// noTokenSet: SENSIVE_SERVICE_IDENTITY_SOURCE is none.
	noTokenSet noToken = "set"
	// noTokenUndetected: it is unset, with no Sensive token file, and the
	// service runs on none of the platforms the client carries a source for.
	noTokenUndetected noToken = "undetected"
	// noTokenKubernetes: it is unset on Kubernetes, with no Sensive token
	// file and no source of the pod's own.
	noTokenKubernetes noToken = "kubernetes"
	// noTokenAmbiguous: it is unset, and the service runs on more than one
	// of the platforms the client carries a source for.
	noTokenAmbiguous noToken = "ambiguous"
	// noTokenHTTP: it is unset, a source was detected, and the checker is
	// plain http to a host that is not a loopback address.
	noTokenHTTP noToken = "http"
)

// identitySource is where the client gets the token a check carries:
// SENSIVE_SERVICE_IDENTITY_SOURCE, or, where it is unset, the platform the
// service runs on. The token's audience is the checker's origin.
type identitySource struct {
	kind     string // sourceFile, sourceAWS, sourceGCP or sourceNone
	path     string // a file's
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

// podAWSVariables give a pod an AWS identity of its own: IRSA, and EKS Pod
// Identity.
var podAWSVariables = []string{"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI"}

// platforms are the platforms a companion module carries a token source
// for, in the order detection asks, and how each is told from the
// environment and the host's files: a variable the platform sets for what
// it runs, or the machine's firmware naming it.
var platforms = []struct {
	name      string
	variables []string
	firmware  string
	maker     string
}{
	{
		name: sourceAWS,
		// Lambda, ECS, a web identity.
		variables: []string{"AWS_LAMBDA_FUNCTION_NAME", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_WEB_IDENTITY_TOKEN_FILE"},
		firmware:  "/sys/class/dmi/id/sys_vendor",
		maker:     "Amazon EC2",
	},
	{
		name: sourceGCP,
		// Cloud Run, Cloud Run jobs, App Engine.
		variables: []string{"K_SERVICE", "CLOUD_RUN_JOB", "GAE_SERVICE"},
		firmware:  "/sys/class/dmi/id/product_name",
		maker:     "Google Compute Engine",
	},
}

// settingsFrom reads the settings from an environment, as os.LookupEnv
// does: each value trimmed, an empty one unset, and every value spelled
// exactly as the contract lists it. A value it cannot read is a
// ConfigError naming the variable; a default never stands in for one.
// Where SENSIVE_SERVICE_IDENTITY_SOURCE is unset, the identity source is
// detected from the platforms the client carries a source for, the
// environment, and the host's files, which read reads.
func settingsFrom(lookup func(string) (string, bool), carried []string, read func(path string) (string, bool)) (settings, error) {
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
	target, secure, err := targetOf(s.dacURL)
	if err != nil {
		return refuse(envDACURL, "is %q: %v", s.dacURL, err)
	}
	s.target, s.secure = target, secure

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

	source, problem := identitySourceFrom(value(envTokenSource), s.dacURL, value, carried, read)
	if problem != "" {
		return refuse(envTokenSource, "%s", problem)
	}
	s.source = source
	return s, nil
}

// identitySourceFrom is the identity source SENSIVE_SERVICE_IDENTITY_SOURCE
// names, for the checker at dacURL, or the one detected where it is unset;
// or the problem with what it names. A token goes only over https, or to a
// loopback address: a named source with an http checker elsewhere is
// refused, and a detected one is no token.
func identitySourceFrom(text, dacURL string, value func(string) string, carried []string, read func(string) (string, bool)) (identitySource, string) {
	// The URL was checked first, so it parses.
	u, _ := url.Parse(dacURL)
	audience := originOf(u)
	plainHTTP := u.Scheme == "http" && !isLoopback(u.Hostname())
	none := func(reason noToken) identitySource {
		return identitySource{kind: sourceNone, audience: audience, reason: reason}
	}

	if text == "" {
		detected := detect(value, carried, read, audience)
		if plainHTTP && detected.kind != sourceNone {
			return none(noTokenHTTP), ""
		}
		return detected, ""
	}
	source := identitySource{audience: audience}
	switch {
	case text == sourceNone:
		return none(noTokenSet), ""
	case text == sourceAWS, text == sourceGCP:
		source.kind = text
	case strings.HasPrefix(text, sourceFile+":") && len(text) > len(sourceFile)+1:
		source.kind, source.path = sourceFile, strings.TrimPrefix(text, sourceFile+":")
	default:
		return identitySource{}, fmt.Sprintf("is %q, want file:<path>, aws, gcp or none, or unset to detect one", text)
	}
	if plainHTTP {
		return identitySource{}, fmt.Sprintf("is set, and %s is http to %s: a token goes only over https, or to a loopback address", envDACURL, u.Hostname())
	}
	return source, ""
}

// detect is the identity source where SENSIVE_SERVICE_IDENTITY_SOURCE is
// unset, found without the network. The first that holds:
//
//  1. The Sensive token file, which a pod mounts: file: it.
//  2. On Kubernetes, aws where the client carries it and the pod has an
//     AWS identity of its own; otherwise none, since a platform's
//     credentials there may be the node's, which every pod on it shares.
//  3. Of the platforms the client carries a source for, the one the
//     service runs on; none where it runs on none of them, or on more
//     than one.
func detect(value func(string) string, carried []string, read func(string) (string, bool), audience string) identitySource {
	found := func(kind, why string) identitySource {
		return identitySource{kind: kind, audience: audience, detected: why}
	}
	none := func(reason noToken) identitySource {
		return identitySource{kind: sourceNone, audience: audience, reason: reason}
	}
	if _, ok := read(sensiveTokenFile); ok {
		source := found(sourceFile, sensiveTokenFile+" is there")
		source.path = sensiveTokenFile
		return source
	}
	if value("KUBERNETES_SERVICE_HOST") != "" {
		for _, name := range podAWSVariables {
			if value(name) != "" && slices.Contains(carried, sourceAWS) {
				return found(sourceAWS, "the pod's own: "+name+" is set")
			}
		}
		return none(noTokenKubernetes)
	}
	var inPlay []identitySource
	for _, platform := range platforms {
		if !slices.Contains(carried, platform.name) {
			continue
		}
		if why := runsOn(platform.variables, platform.firmware, platform.maker, value, read); why != "" {
			inPlay = append(inPlay, found(platform.name, why))
		}
	}
	switch len(inPlay) {
	case 0:
		return none(noTokenUndetected)
	case 1:
		return inPlay[0]
	default:
		return none(noTokenAmbiguous)
	}
}

// runsOn says why the service runs on a platform, from a variable the
// platform sets or the machine's firmware naming it; "" where it does not.
func runsOn(variables []string, firmware, maker string, value func(string) string, read func(string) (string, bool)) string {
	for _, name := range variables {
		if value(name) != "" {
			return name + " is set"
		}
	}
	if text, ok := read(firmware); ok && strings.TrimSpace(text) == maker {
		return firmware + " names " + maker
	}
	return ""
}

// readPlatformFile reads one of the host's files that detection reads: a
// regular file, no more than a token may hold.
func readPlatformFile(path string) (string, bool) {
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
func targetOf(checkerURL string) (target string, secure bool, err error) {
	u, err := url.Parse(checkerURL)
	if err != nil {
		return "", false, err
	}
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
func (s settings) logAttrs(credential string) []any {
	if s.mode == ModeDisabled {
		return []any{slog.String("mode", string(s.mode))}
	}
	return []any{
		slog.String("mode", string(s.mode)),
		slog.String("dac_url", s.dacURL),
		slog.String("environment", s.environment.String()),
		slog.Int64("timeout_ms", s.timeout.Milliseconds()),
		slog.String("credential", credential),
	}
}
