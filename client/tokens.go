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
	"encoding/base64"
	"encoding/json"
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

	"golang.org/x/sync/singleflight"
)

// maxTokenBytes is the most a token, or a token file, may hold. Every
// platform's token is a few kilobytes; the bound keeps a path that names
// something else, such as a log or /dev/zero, from being read into memory.
const maxTokenBytes = 16 * 1024

// fileRecheck is how long a token read from a file serves before the file
// is read again. A platform replaces its token long before it expires.
const fileRecheck = time.Second

// refetchBeforeExpiry is how long before a platform's token expires the
// next is fetched, in the background while the held one still serves: half
// the life of the shortest token a platform signs, a minute.
const refetchBeforeExpiry = 30 * time.Second

// holdRefusal is how long a source's refusal is held: every check in that
// time gets it, and none asks the source again. A platform's requests can
// count against a quota its other workloads share, so a fleet the platform
// refuses must not ask again with every check.
const holdRefusal = time.Second

// retryDetected is how often a detected source that got no token is asked
// again, in the background.
const retryDetected = time.Second

// holdToken is the least time a platform's token is held, however near
// its expiry it arrives, so the platform is asked at most once per
// holdToken: as by a platform that hands out a token again near its end, a
// host whose clock runs ahead of the platform's, or a token that names no
// expiry.
const holdToken = time.Second

// tokenProvider is the source of the token a check carries, and the
// checker's origin the token must be minted for. It runs one fetch at a
// time, holds a platform's token until refetchBeforeExpiry of its expiry
// and for holdToken at least, and holds a refusal for holdRefusal.
type tokenProvider struct {
	audience string
	// fetch fetches a token: a platform's Fetch for the audience, or the
	// file's read.
	fetch func(ctx context.Context) (string, error)
	// holds says whether the provider holds the tokens fetch gives until
	// they near their expiry: a platform's, which it fetches over the
	// network; a file, which fileToken reads again each second, is read.
	holds bool
	// name is the source as the log names it: the platform's name, or a
	// file's path.
	name string
	// detected says why the source was detected, for one detected where
	// SENSIVE_SERVICE_IDENTITY_SOURCE is unset; "" for one it names.
	detected string
	// timeout is a check's, which bounds a fetch.
	timeout time.Duration

	fetches singleflight.Group

	mu        sync.Mutex
	token     string    // the token held, "" for none
	expires   time.Time // when it stops serving
	refetchAt time.Time // when the next is fetched, in the background
	refused   error     // the last refusal
	refusedAt time.Time // when it came
	// failing is zero while a detected source gives tokens; otherwise it is
	// when the source last failed or was last asked again.
	failing time.Time
	// closed is set once the client is closing, after which no retry starts.
	closed  bool
	retries sync.WaitGroup
}

// newTokenProvider is the provider for a source, which is not none.
func newTokenProvider(s identitySource, timeout time.Duration) *tokenProvider {
	p := &tokenProvider{audience: s.audience, detected: s.detected, timeout: timeout}
	if s.kind == sourceFile {
		file := &fileToken{path: s.path}
		p.name, p.fetch = s.path, file.Token
		return p
	}
	fetch := s.platform.Fetch
	p.name, p.holds = s.kind, true
	p.fetch = func(ctx context.Context) (string, error) { return fetch(ctx, s.audience) }
	return p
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
// carries the token.
func (p *tokenProvider) authorization(ctx context.Context) (string, error) {
	token, err := p.current(ctx)
	if err != nil {
		return "", err
	}
	return bearerFor(token, p.audience)
}

// current is the token: the one held until its refetch is due, or the held
// one while a fetch replaces it in the background, or the refusal held;
// otherwise a fetch's. A check waits for a fetch no longer than its own
// context allows, whatever the source does with the context it is given.
func (p *tokenProvider) current(ctx context.Context) (string, error) {
	p.mu.Lock()
	held, expires, refetchAt, refused, refusedAt := p.token, p.expires, p.refetchAt, p.refused, p.refusedAt
	p.mu.Unlock()
	now := time.Now()
	valid := held != "" && now.Before(expires)
	if valid && now.Before(refetchAt) {
		return held, nil
	}
	if refused != nil && now.Sub(refusedAt) < holdRefusal {
		if valid {
			return held, nil
		}
		return "", refused
	}
	fetched := p.fetches.DoChan("", p.fetchOnce)
	if valid {
		return held, nil
	}
	select {
	case got := <-fetched:
		if got.Err != nil {
			return "", got.Err
		}
		return got.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// fetchOnce is one fetch, on a context of its own the timeout bounds, so a
// check that stops waiting leaves it to finish for the next. It records
// the token, held until its expiry, or the refusal.
func (p *tokenProvider) fetchOnce() (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	token, err := p.fetch(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if err != nil {
		p.refused, p.refusedAt = err, now
		return "", err
	}
	p.refused = nil
	if p.holds {
		// A token that names no expiry, or is no JWT, has expired already;
		// the check refuses the latter. Whatever its expiry, the token
		// serves holdToken, and the checker, whose clock is the one that
		// counts, decides whether it is still good.
		expires := now
		if c, err := claimsOf(token); err == nil && c.Exp > 0 {
			expires = time.Unix(int64(c.Exp), 0)
		}
		least := now.Add(holdToken)
		p.token, p.expires, p.refetchAt = token, later(expires, least), later(expires.Add(-refetchBeforeExpiry), least)
	}
	return token, nil
}

// later is the later of two times.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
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
	c, err := claimsOf(token)
	if err != nil {
		return "", err
	}
	if !slices.Contains(c.Aud, audience) {
		return "", fmt.Errorf("the token is not for the checker: its audience is not %s", audience)
	}
	return "Bearer " + token, nil
}

// claims are what the client reads of a token, without verifying it: the
// checker verifies.
type claims struct {
	Aud audiences `json:"aud"`
	Exp float64   `json:"exp"`
}

// audiences is a JWT's aud, which is one string or a list of them.
type audiences []string

func (a *audiences) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*a = audiences{one}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(a))
}

// claimsOf is a token's claims, once it is known to be a compact JWS of at
// most maxTokenBytes. Its error never carries the token.
func claimsOf(token string) (claims, error) {
	if len(token) > maxTokenBytes || !isCompactJWS(token) {
		return claims{}, errNotAJWT
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	var c claims
	if err != nil || json.Unmarshal(payload, &c) != nil {
		return claims{}, errNotAJWT
	}
	return c, nil
}

// isCompactJWS reports whether a token is a compact JWS and nothing else:
// three base64url parts, none of them empty. The metadata carries all
// three, so all three are checked. Go's base64 decoder would not do: it
// skips newlines.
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
