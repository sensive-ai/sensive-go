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
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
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
// Registering a source does not choose it; the environment does. It panics
// for any other platform, or for one registered twice.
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
	// timeout is a check's, which bounds a fetch.
	timeout time.Duration

	fetches singleflight.Group

	mu sync.Mutex
	// failing is zero while a detected source gives tokens; otherwise it is
	// when the source last failed or was last asked again.
	failing time.Time
	// closed is set once the client is closing, after which no retry starts.
	closed  bool
	retries sync.WaitGroup
}

// newTokenProvider is the provider for a source, which is not none. A
// platform's source comes from its module, which a service that runs
// elsewhere leaves out: without it, the source is a ConfigError naming the
// module.
func newTokenProvider(s identitySource, timeout time.Duration) (*tokenProvider, error) {
	p := &tokenProvider{audience: s.audience, detected: s.detected, timeout: timeout}
	switch s.kind {
	case sourceFile:
		p.name, p.source = s.path, &fileToken{path: s.path}
	case sourceAWS, sourceGCP:
		newSource, ok := companion(s.kind)
		if !ok {
			return nil, &ConfigError{
				Variable: envIdentitySource,
				Problem: fmt.Sprintf("is %q: add github.com/sensive-ai/sensive-go/%s and import it once, which fetches %s tokens",
					s.kind, s.kind, strings.ToUpper(s.kind)),
			}
		}
		p.name, p.source = s.kind, newSource(s.audience)
		if p.source == nil {
			return nil, &ConfigError{Variable: envIdentitySource, Problem: fmt.Sprintf("is %q: its module made no source", s.kind)}
		}
	}
	return p, nil
}

// bearer is the authorization metadata a check carries, "" for none. A
// source the environment names that gets no token fails the check. A
// detected one leaves the check without one instead: a check waits on it
// no more than half its timeout, and once it has failed, the checks after
// it go without while it is asked again in the background, at most once
// per retryDetected, until it gives a token.
func (p *tokenProvider) bearer(ctx context.Context) (string, error) {
	if p.detected == "" {
		return p.authorization(ctx)
	}
	if p.goWithout() {
		return "", nil
	}
	wait, cancel := context.WithTimeout(ctx, p.timeout/2)
	defer cancel()
	header, err := p.authorization(wait)
	// A wait that ran out counts as the source failing, so the checks after
	// it go without rather than each waiting; a caller that gave up says
	// nothing of the source.
	if err == nil || ctx.Err() == nil {
		p.record(err)
	}
	return header, nil
}

// goWithout reports whether the detected source is failing, so a check goes
// without its token, and asks the source again in the background once
// retryDetected has passed since it last failed or was asked.
func (p *tokenProvider) goWithout() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failing.IsZero() {
		return false
	}
	if !p.closed && time.Since(p.failing) >= retryDetected {
		p.failing = time.Now()
		p.retries.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
			defer cancel()
			_, err := p.authorization(ctx)
			p.record(err)
		})
	}
	return true
}

// record records whether the detected source gave a token. The client warns
// when a run of failures begins, naming the source but not its error, which
// a platform's SDK may fill with account details (a source the environment
// names fails the check with it), and logs when the run ends.
func (p *tokenProvider) record(err error) {
	p.mu.Lock()
	was := !p.failing.IsZero()
	if err != nil {
		p.failing = time.Now()
	} else {
		p.failing = time.Time{}
	}
	p.mu.Unlock()
	switch {
	case err != nil && !was:
		slog.Warn("sensive: no token from the detected source; "+noCredential+". Name the source in "+envIdentitySource+" to have a check fail with the reason, or set it to none to stop asking for one",
			slog.String("source", p.name), slog.String("detected", p.detected))
	case err == nil && was:
		slog.Info("sensive: checks carry a token again", slog.String("source", p.name))
	}
}

// authorization is the authorization metadata a check carries: the token,
// once it is known to be one minted for the checker. Its error never
// carries the token. One fetch runs at a time, on a context of its own the
// timeout bounds, so a check that stops waiting leaves it to finish for the
// next; and a check waits no longer than its own context allows, whatever
// the source does with the context it is given.
func (p *tokenProvider) authorization(ctx context.Context) (string, error) {
	fetched := p.fetches.DoChan("", func() (any, error) {
		fetch, cancel := context.WithTimeout(context.Background(), p.timeout)
		defer cancel()
		return p.source.Token(fetch)
	})
	select {
	case got := <-fetched:
		if got.Err != nil {
			return "", got.Err
		}
		return bearerFor(got.Val.(string), p.audience)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// wait stops new retries and waits for those still in the background.
func (p *tokenProvider) wait() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.retries.Wait()
}

// errNotAJWT is the error for a token that is not a compact JWS of at most
// maxTokenBytes.
var errNotAJWT = fmt.Errorf("the token is not a JWT of at most %d bytes", maxTokenBytes)

// bearerFor is the authorization metadata that carries a token, once the
// token is known to be one minted for the checker: a JWT whose aud names
// the checker's origin. Anything else is an error, and no error carries the
// token: a token sent where it was not minted for is a credential given
// away, such as the Kubernetes API token a misnamed file holds.
func bearerFor(token, audience string) (string, error) {
	if len(token) > maxTokenBytes || !isCompactJWS(token) {
		return "", errNotAJWT
	}
	// Read without verifying it: the checker verifies, so an algorithm the
	// parser does not know is no reason to refuse it. The parser's error,
	// which may quote the token, is dropped.
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil && !errors.Is(err, jwt.ErrTokenUnverifiable) {
		return "", errNotAJWT
	}
	if aud, err := claims.GetAudience(); err != nil || !slices.Contains(aud, audience) {
		return "", fmt.Errorf("the token is not for the checker: its audience is not %s", audience)
	}
	return "Bearer " + token, nil
}

// isCompactJWS reports whether a token is a compact JWS and nothing else:
// three base64url parts, none of them empty. The parser reads the first
// two, and the metadata carries the third too, so all three are checked.
// Go's base64 decoder would not do: it skips newlines.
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

// Token is the token the file holds, without the whitespace or byte-order
// mark around it, read again once fileRecheck has passed. The lock is not
// held while the file is read.
func (f *fileToken) Token(context.Context) (string, error) {
	f.mu.Lock()
	token, readAt := f.token, f.readAt
	f.mu.Unlock()
	if token != "" && time.Since(readAt) < fileRecheck {
		return token, nil
	}
	text, err := readBounded(f.path)
	if err != nil {
		return "", err
	}
	token = strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
	if token == "" {
		return "", fmt.Errorf("the token file %s is empty", f.path)
	}
	f.mu.Lock()
	f.token, f.readAt = token, time.Now()
	f.mu.Unlock()
	return token, nil
}

// readBounded is a file's text, read no further than maxTokenBytes. Only a
// regular file is read, and it is checked once it is open: opened without
// blocking, a FIFO or a device in its place is refused rather than waited
// on, even one swapped in after any earlier look at the path.
func readBounded(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("the token file %s is not a regular file", path)
	}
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
