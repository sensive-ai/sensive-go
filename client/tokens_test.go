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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
	accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const audience = "https://dac.example.com"

// jwtWith is a JWT with the given claims, signed with a key nothing checks.
func jwtWith(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("a key nothing checks"))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// logs is what the default logger writes while a test runs.
type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func captureLogs(t *testing.T) *logs {
	t.Helper()
	captured := &logs{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(captured, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return captured
}

// jwtSigned is a JWT whose header names an algorithm, and whose signature
// is a placeholder: what a platform signs with is the checker's to verify.
func jwtSigned(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	part := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return part(map[string]string{"alg": alg, "typ": "JWT"}) + "." + part(claims) + ".c2lnbmF0dXJl"
}

func TestOnlyATokenMintedForTheCheckerIsSent(t *testing.T) {
	forTheChecker := jwtWith(t, jwt.MapClaims{"aud": audience})
	t.Run("its algorithm is one the client does not know", func(t *testing.T) {
		token := jwtSigned(t, "ES256K", map[string]any{"aud": audience})
		if header, err := bearerFor(token, audience); err != nil || header != "Bearer "+token {
			t.Fatalf("bearerFor = %q, %v; want the token", header, err)
		}
	})
	for name, tc := range map[string]struct {
		token string
		ok    bool
	}{
		"its aud is the checker's origin":    {forTheChecker, true},
		"its aud lists the checker's origin": {jwtWith(t, jwt.MapClaims{"aud": []string{"https://other.example.com", audience}}), true},
		"its aud is another origin":          {jwtWith(t, jwt.MapClaims{"aud": "https://elsewhere.example.com"}), false},
		"its aud is the origin with a path":  {jwtWith(t, jwt.MapClaims{"aud": audience + "/api/dac"}), false},
		"it has no aud":                      {jwtWith(t, jwt.MapClaims{"sub": "billing-api"}), false},
		"it is an opaque key":                {"sk_live_opaque_key", false},
		"it has a fourth part":               {forTheChecker + ".extra", false},
		"a part is not base64url":            {forTheChecker + "=", false},
		"a part is empty":                    {forTheChecker[:strings.LastIndex(forTheChecker, ".")+1], false},
		"it is longer than 16 KiB":           {jwtWith(t, jwt.MapClaims{"aud": audience, "pad": strings.Repeat("a", maxTokenBytes)}), false},
	} {
		t.Run(name, func(t *testing.T) {
			header, err := bearerFor(tc.token, audience)
			if tc.ok {
				if err != nil || header != "Bearer "+tc.token {
					t.Fatalf("bearerFor = %q, %v; want the token", header, err)
				}
				return
			}
			if err == nil || header != "" {
				t.Fatalf("bearerFor = %q, %v; want a refusal", header, err)
			}
			if strings.Contains(err.Error(), tc.token) {
				t.Errorf("the error quotes the token: %v", err)
			}
		})
	}
}

func TestATokenFileIsReadTrimmedAndBounded(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	token := jwtWith(t, jwt.MapClaims{"aud": audience})

	got, err := (&fileToken{path: write("bom", "\ufeff  "+token+"\r\n")}).Token(context.Background())
	if err != nil || got != token {
		t.Fatalf("Token = %q, %v; want the token without the byte-order mark or whitespace", got, err)
	}
	for name, path := range map[string]string{
		"empty":               write("empty", " \n"),
		"longer than 16 KiB":  write("long", strings.Repeat("a", maxTokenBytes+1)),
		"not text":            write("binary", "\xff\xfe\xfd"),
		"a directory":         dir,
		"a path with no file": filepath.Join(dir, "missing"),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := (&fileToken{path: path}).Token(context.Background()); err == nil {
				t.Fatalf("Token = %q; want an error", got)
			}
		})
	}
}

func TestATokenFileIsReadAgainAtMostOnceASecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		write := func(contents string) {
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := &fileToken{path: path}
		read := func() string {
			token, err := file.Token(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return token
		}

		write("first")
		if got := read(); got != "first" {
			t.Fatalf("Token = %q", got)
		}
		write("second")
		time.Sleep(fileRecheck - time.Millisecond)
		if got := read(); got != "first" {
			t.Fatalf("within a second, Token = %q; want the token held", got)
		}
		time.Sleep(time.Millisecond)
		if got := read(); got != "second" {
			t.Fatalf("after a second, Token = %q; want the file read again", got)
		}
	})
}

// source is a token source that answers as a test says, counting the
// times it is asked.
type source struct {
	asked  atomic.Int32
	answer atomic.Value // func(context.Context) (string, error)
}

func answeringWith(answer func(context.Context) (string, error)) *source {
	s := &source{}
	s.answer.Store(answer)
	return s
}

func (s *source) Token(ctx context.Context) (string, error) {
	s.asked.Add(1)
	return s.answer.Load().(func(context.Context) (string, error))(ctx)
}

func detectedProvider(s TokenSource) *tokenProvider {
	return &tokenProvider{audience: audience, source: s, name: "aws", detected: "AWS_LAMBDA_FUNCTION_NAME is set"}
}

func TestADetectedSourceWithNoTokenLeavesTheCheckWithoutOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logged := captureLogs(t)
		// The platform's error names the account, which no log line may.
		src := answeringWith(func(context.Context) (string, error) {
			return "", errors.New("arn:aws:iam::123456789012:role/billing is not authorized")
		})
		p := detectedProvider(src)
		const timeout = 2 * time.Second

		if header, err := p.bearer(context.Background(), timeout); header != "" || err != nil {
			t.Fatalf("bearer = %q, %v; want no token and no error", header, err)
		}
		// Within a second, a check goes without one, asking nothing.
		if header, err := p.bearer(context.Background(), timeout); header != "" || err != nil || src.asked.Load() != 1 {
			t.Fatalf("bearer = %q, %v after %d asks; want no token, one ask", header, err, src.asked.Load())
		}

		// A second later the source has a token: the next check goes
		// without, and asks again in the background.
		token := jwtWith(t, jwt.MapClaims{"aud": audience})
		src.answer.Store(func(context.Context) (string, error) { return token, nil })
		time.Sleep(retryDetected)
		if header, _ := p.bearer(context.Background(), timeout); header != "" {
			t.Fatalf("bearer = %q; want no token while the retry runs", header)
		}
		synctest.Wait()
		if header, err := p.bearer(context.Background(), timeout); header != "Bearer "+token || err != nil {
			t.Fatalf("bearer = %q, %v; want the token once the retry got it", header, err)
		}

		out := logged.String()
		if n := strings.Count(out, "no token from the detected source"); n != 1 {
			t.Errorf("warned %d times, want once:\n%s", n, out)
		}
		if !strings.Contains(out, "source=aws") || !strings.Contains(out, "checks carry a token again") {
			t.Errorf("the logs name neither the source nor its recovery:\n%s", out)
		}
		if strings.Contains(out, "123456789012") || strings.Contains(out, token) {
			t.Errorf("the logs carry the source's error or its token:\n%s", out)
		}
	})
}

func TestAHungDetectedSourceCostsOneCheckHalfItsTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		captureLogs(t)
		src := answeringWith(func(ctx context.Context) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		})
		p := detectedProvider(src)
		const timeout = 2 * time.Second

		start := time.Now()
		if header, err := p.bearer(context.Background(), timeout); header != "" || err != nil {
			t.Fatalf("bearer = %q, %v; want no token and no error", header, err)
		}
		if waited := time.Since(start); waited != timeout/2 {
			t.Fatalf("the check waited %v, want %v", waited, timeout/2)
		}
		start = time.Now()
		p.bearer(context.Background(), timeout)
		if waited := time.Since(start); waited != 0 || src.asked.Load() != 1 {
			t.Fatalf("the next check waited %v after %d asks; want no wait, one ask", waited, src.asked.Load())
		}
		synctest.Wait()
	})
}

func TestACallerThatStopsWaitingIsNotTheSourceFailing(t *testing.T) {
	src := answeringWith(func(ctx context.Context) (string, error) { return "", ctx.Err() })
	p := detectedProvider(src)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.bearer(ctx, time.Second)
	if !p.failing.IsZero() {
		t.Error("a check its caller cancelled marked the source failing")
	}
}

func TestANamedSourceWithNoTokenFailsTheCheck(t *testing.T) {
	logged := captureLogs(t)
	p := detectedProvider(answeringWith(func(context.Context) (string, error) { return "", errors.New("no credentials") }))
	p.detected = ""
	if header, err := p.bearer(context.Background(), time.Second); err == nil || header != "" {
		t.Fatalf("bearer = %q, %v; want the source's error", header, err)
	}
	if strings.Contains(logged.String(), "detected source") {
		t.Errorf("a named source warned as a detected one:\n%s", logged)
	}
}

// registered makes a platform's companion registered for one test.
func registered(t *testing.T, platform string, newSource func(string) TokenSource) {
	t.Helper()
	RegisterTokenSource(platform, newSource)
	t.Cleanup(func() {
		companions.Lock()
		delete(companions.sources, platform)
		companions.Unlock()
	})
}

func TestOnlyAPlatformsCompanionRegistersOnce(t *testing.T) {
	panics := func(f func()) (panicked bool) {
		defer func() { panicked = recover() != nil }()
		f()
		return false
	}
	newSource := func(string) TokenSource { return answeringWith(nil) }
	if !panics(func() { RegisterTokenSource("azure", newSource) }) {
		t.Error("a platform with no source registered")
	}
	registered(t, "gcp", newSource)
	if !panics(func() { RegisterTokenSource("gcp", newSource) }) {
		t.Error("a platform registered twice")
	}
	if got := carriedPlatforms(); len(got) != 1 || got[0] != "gcp" {
		t.Errorf("carriedPlatforms = %v, want [gcp]", got)
	}
}

func TestAPlatformNamedWithoutItsCompanionNamesTheModule(t *testing.T) {
	s, err := settingsFrom(lookupIn(map[string]string{
		"SENSIVE_DAC_URL":                 "https://dac.example.com",
		"SENSIVE_SERVICE_IDENTITY_SOURCE": "aws",
	}), nil, noFiles)
	if err != nil {
		t.Fatal(err)
	}
	_, err = newClient(s)
	var refused *ConfigError
	if !errors.As(err, &refused) || refused.Variable != "SENSIVE_SERVICE_IDENTITY_SOURCE" ||
		!strings.Contains(err.Error(), "github.com/sensive-ai/sensive-go/aws") {
		t.Fatalf("err = %v, want a ConfigError naming the aws module", err)
	}
}

func TestAPlatformsCompanionGivesTheChecksToken(t *testing.T) {
	c := newChecker(answering(allow(), nil))
	checkerURL := serve(t, c, nil)
	var asked string
	registered(t, "aws", func(audience string) TokenSource {
		asked = audience
		return answeringWith(func(context.Context) (string, error) {
			return jwtWith(t, jwt.MapClaims{"aud": audience}), nil
		})
	})
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": checkerURL, "SENSIVE_SERVICE_IDENTITY_SOURCE": "aws"})

	if result := client.CheckAccess(context.Background(), sampleRequest()); result.Source != SourceChecker {
		t.Fatalf("result = %+v", result)
	}
	got := <-c.arrived
	if want := strings.TrimSuffix(checkerURL, "/api/dac"); asked != want {
		t.Errorf("the source was made for %q, want the checker's origin %q", asked, want)
	}
	if len(got.authorization) != 1 || !strings.HasPrefix(got.authorization[0], "Bearer ") {
		t.Errorf("sent authorization %q, want the companion's token", got.authorization)
	}
}

func TestTheCallersOwnAuthorizationIsNeverSent(t *testing.T) {
	c := newChecker(answering(allow(), nil))
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": serve(t, c, nil), "SENSIVE_SERVICE_IDENTITY_SOURCE": "none"})
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer the-callers-token", "x-request-id", "r-1")

	client.CheckAccess(ctx, sampleRequest())
	got := <-c.arrived
	if len(got.authorization) != 0 {
		t.Errorf("sent authorization %q, want none", got.authorization)
	}
}

func TestALogOnlyFailureIsLoggedOnceUntilOneSucceeds(t *testing.T) {
	logged := captureLogs(t)
	var failing atomic.Bool
	c := newChecker(func(context.Context) (*accessv1.AccessCheckResponse, error) {
		if failing.Load() {
			return nil, status.Error(codes.Unauthenticated, "no credential")
		}
		return allow(), nil
	})
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": serve(t, c, nil), "SENSIVE_MODE": "LOG_ONLY"})
	check := func() {
		client.CheckAccess(context.Background(), sampleRequest())
		client.background.Wait()
	}

	failing.Store(true)
	check()
	check()
	failing.Store(false)
	check()
	failing.Store(true)
	check()

	if n := strings.Count(logged.String(), "a LOG_ONLY check failed"); n != 2 {
		t.Errorf("logged %d failures, want one per run of them:\n%s", n, logged)
	}
}

func TestFromEnvSaysWhereTheTokenComesFrom(t *testing.T) {
	logged := captureLogs(t)
	t.Setenv("SENSIVE_DAC_URL", "https://dac.example.com/api/dac")
	t.Setenv("SENSIVE_MODE", "")
	t.Setenv("SENSIVE_SERVICE_IDENTITY_SOURCE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if _, err := os.Stat(sensiveTokenFile); err == nil {
		t.Skip("this host has the Sensive token file")
	}

	client, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	out := logged.String()
	if !strings.Contains(out, "no token (Kubernetes, with no Sensive token file)") ||
		!strings.Contains(out, "audience is https://dac.example.com") {
		t.Errorf("the log neither says where the token comes from nor warns:\n%s", out)
	}
}
