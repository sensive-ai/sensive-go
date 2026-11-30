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

// The token a check carries: one the service's own platform signs for it,
// from the source SENSIVE_SERVICE_IDENTITY_SOURCE names, or the one
// detected where it is unset. The deployment admits it as one of its
// service accounts. A token is never logged, and goes nowhere but the
// checker it was minted for.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

// maxTokenBytes is the most a token, or a token file, may hold. Every
// platform's token is a few kilobytes; the bound keeps a path that names
// something else, such as a log or /dev/zero, from being read into memory.
const maxTokenBytes = 16 * 1024

// fileRecheck is how long a token read from a file serves before the file
// is read again. A platform replaces its token long before it expires.
const fileRecheck = time.Second

// retryDetected is how often a detected source that got no token is asked
// again, in the background.
const retryDetected = time.Second

// TokenSource is a platform's source of the token a check carries, which a
// companion module provides: github.com/sensive-ai/sensive-go/aws for AWS,
// github.com/sensive-ai/sensive-go/gcp for GCP. It fetches the token with
// the platform's own SDK, holds it, and fetches the next before it expires.
type TokenSource interface {
	// Token is a token minted for the checker's origin, the audience the
	// source was made for. Its error never carries a token.
	Token(ctx context.Context) (string, error)
}

// companions are the platform token sources registered: a companion module
// imported.
var companions = struct {
	sync.Mutex
	sources map[string]func(audience string) TokenSource
}{sources: map[string]func(string) TokenSource{}}

// RegisterTokenSource makes a platform's token source one
// SENSIVE_SERVICE_IDENTITY_SOURCE can name, and one the client detects
// where it is unset. platform is "aws" or "gcp", and newSource makes the
// source for a checker's origin. A companion module calls it from its init
// function, so a service only imports the module, once:
//
//	import _ "github.com/sensive-ai/sensive-go/aws"
//
// It configures nothing. It panics for any other platform, or for one
// registered twice.
func RegisterTokenSource(platform string, newSource func(audience string) TokenSource) {
	if platform != sourceAWS && platform != sourceGCP {
		panic(fmt.Sprintf("sensive: no platform token source is named %q", platform))
	}
	if newSource == nil {
		panic("sensive: RegisterTokenSource of a nil source")
	}
	companions.Lock()
	defer companions.Unlock()
	if _, ok := companions.sources[platform]; ok {
		panic(fmt.Sprintf("sensive: the %s token source is registered twice", platform))
	}
	companions.sources[platform] = newSource
}

// carriedPlatforms are the platforms a companion module is imported for.
func carriedPlatforms() []string {
	companions.Lock()
	defer companions.Unlock()
	var carried []string
	for _, platform := range platforms {
		if _, ok := companions.sources[platform.name]; ok {
			carried = append(carried, platform.name)
		}
	}
	return carried
}

// companion is the registered maker of a platform's source.
func companion(platform string) (func(string) TokenSource, bool) {
	companions.Lock()
	defer companions.Unlock()
	newSource, ok := companions.sources[platform]
	return newSource, ok
}

// tokenProvider is a source of the token a check carries, and the
// checker's origin the token must be minted for.
type tokenProvider struct {
	audience string
	source   TokenSource
	// name is the source as the log names it: aws, gcp, or a file's path.
	name string
	// detected says why the source was detected, for one detected where
	// SENSIVE_SERVICE_IDENTITY_SOURCE is unset; "" for one it names.
	detected string

	mu sync.Mutex
	// failing is when a detected source last got no token: zero while it
	// gets one.
	failing time.Time
	retries sync.WaitGroup
}

// newTokenProvider is the provider for a source. A platform's source
// comes from its companion module, which a service that runs elsewhere
// leaves out: without it, the source is a ConfigError naming the module.
func newTokenProvider(s identitySource) (*tokenProvider, error) {
	p := &tokenProvider{audience: s.audience, detected: s.detected}
	switch s.kind {
	case sourceFile:
		p.name, p.source = s.path, &fileToken{path: s.path}
	case sourceAWS, sourceGCP:
		newSource, ok := companion(s.kind)
		if !ok {
			return nil, &ConfigError{
				Variable: envTokenSource,
				Problem: fmt.Sprintf("is %q: add github.com/sensive-ai/sensive-go/%s and import it once, which fetches %s tokens",
					s.kind, s.kind, strings.ToUpper(s.kind)),
			}
		}
		p.name, p.source = s.kind, newSource(s.audience)
	default:
		return nil, &ConfigError{Variable: envTokenSource, Problem: "names no token source"}
	}
	return p, nil
}

// bearer is the authorization metadata a check carries, "" for none. A
// source the environment names that gets no token fails the check. A
// detected one leaves the check without one instead, and warns once: a
// check waits on it no more than half its timeout, and once it has failed
// it is asked again in the background, at most once a second and for no
// longer than a check's timeout, until it gets a token.
func (p *tokenProvider) bearer(ctx context.Context, timeout time.Duration) (string, error) {
	if p.detected == "" {
		return p.authorization(ctx)
	}
	p.mu.Lock()
	if !p.failing.IsZero() {
		if time.Since(p.failing) >= retryDetected {
			p.failing = time.Now()
			p.retries.Add(1)
			go func() {
				defer p.retries.Done()
				retry, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				p.tryDetected(retry)
			}()
		}
		p.mu.Unlock()
		return "", nil
	}
	p.mu.Unlock()

	wait, cancel := context.WithTimeout(ctx, timeout/2)
	defer cancel()
	header, err := p.authorization(wait)
	switch {
	case err == nil:
		p.recovered()
		return header, nil
	case ctx.Err() == nil:
		// The source failed, or the wait for it ran out, which counts as
		// failing too: the checks after it go without a token rather than
		// each waiting, and the retry in the background fetches it.
		p.failed()
	}
	return "", nil
}

// tryDetected asks a detected source again, recording whether it gave a
// token.
func (p *tokenProvider) tryDetected(ctx context.Context) {
	if _, err := p.authorization(ctx); err != nil {
		p.failed()
		return
	}
	p.recovered()
}

// failed records that the detected source gave no token, warning the first
// time. The warning names the source, not its error, which a platform's SDK
// may fill with account details; a source named fails the check with it.
func (p *tokenProvider) failed() {
	p.mu.Lock()
	first := p.failing.IsZero()
	p.failing = time.Now()
	p.mu.Unlock()
	if first {
		slog.Warn("sensive: no token from the detected source; checks carry no credential, which a deployment admits only while its front door is off. Name the source in "+envTokenSource+" to have a check fail with the reason, or set it to none to stop asking for one",
			slog.String("source", p.name), slog.String("detected", p.detected))
	}
}

// recovered records that the detected source gave a token, logging it when
// it had not.
func (p *tokenProvider) recovered() {
	p.mu.Lock()
	was := !p.failing.IsZero()
	p.failing = time.Time{}
	p.mu.Unlock()
	if was {
		slog.Info("sensive: checks carry a token again", slog.String("source", p.name))
	}
}

// authorization is the authorization metadata a check carries: the token,
// once it is known to be one minted for the checker. Its error never
// carries the token.
func (p *tokenProvider) authorization(ctx context.Context) (string, error) {
	token, err := p.source.Token(ctx)
	if err != nil {
		return "", err
	}
	return bearerFor(token, p.audience)
}

// wait waits for the retries still in the background.
func (p *tokenProvider) wait() {
	p.retries.Wait()
}

// bearerFor is the authorization metadata that carries a token, once the
// token is known to be one minted for the checker: a JWT whose aud names
// the checker's origin. Anything else is an error, and no error carries the
// token: a token sent where it was not minted for is a credential given
// away, such as the Kubernetes API token a misnamed file holds.
func bearerFor(token, audience string) (string, error) {
	notAJWT := fmt.Errorf("the token is not a JWT of at most %d bytes", maxTokenBytes)
	if len(token) > maxTokenBytes || !isCompactJWS(token) {
		return "", notAJWT
	}
	// Read without verifying it: the checker verifies, so an algorithm the
	// parser does not know is no reason to refuse it. The parser's error,
	// which may quote the token, is dropped.
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil && !errors.Is(err, jwt.ErrTokenUnverifiable) {
		return "", notAJWT
	}
	if aud, err := claims.GetAudience(); err != nil || !slices.Contains(aud, audience) {
		return "", fmt.Errorf("the token is not for the checker: its audience is not %s", audience)
	}
	return "Bearer " + token, nil
}

// isCompactJWS reports whether a token is a compact JWS and nothing else:
// three base64url parts, none of them empty. The parser reads the first
// two, and the metadata carries the third too, so all three are checked.
func isCompactJWS(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool {
			return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_')
		}) {
			return false
		}
	}
	return true
}

// fileToken is a token in a file the platform keeps fresh, read again at
// most once per fileRecheck, so a busy service does not read the file for
// every check.
type fileToken struct {
	path string

	mu     sync.Mutex
	token  string
	readAt time.Time
}

func (f *fileToken) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.token != "" && time.Since(f.readAt) < fileRecheck {
		return f.token, nil
	}
	text, err := readBounded(f.path)
	if err != nil {
		return "", err
	}
	token := strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
	if token == "" {
		return "", fmt.Errorf("the token file %s is empty", f.path)
	}
	f.token, f.readAt = token, time.Now()
	return token, nil
}

// readBounded is a file's text, read no further than maxTokenBytes. Only a
// regular file is read: opening a FIFO or a device could block or never
// end.
func readBounded(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("the token file %s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	if len(data) > maxTokenBytes {
		return "", fmt.Errorf("the token file %s holds more than %d bytes", path, maxTokenBytes)
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("the token file %s is not text", path)
	}
	return string(data), nil
}
