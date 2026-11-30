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

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const audience = "https://dac.example.com"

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

// jwtFor is a JWT minted for an audience.
func jwtFor(t *testing.T, audience string) string {
	t.Helper()
	return jwtSigned(t, "ES384", map[string]any{"aud": audience})
}

// writeFile writes a file in dir and returns its path.
func writeFile(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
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

func TestOnlyATokenMintedForTheCheckerIsSent(t *testing.T) {
	forTheChecker := jwtFor(t, audience)
	for name, tc := range map[string]struct {
		token string
		ok    bool
	}{
		"its aud is the checker's origin":               {forTheChecker, true},
		"its aud lists the checker's origin":            {jwtSigned(t, "ES384", map[string]any{"aud": []string{"https://other.example.com", audience}}), true},
		"its algorithm is one the client does not know": {jwtSigned(t, "ES256K", map[string]any{"aud": audience}), true},
		"its aud is another origin":                     {jwtFor(t, "https://elsewhere.example.com"), false},
		"its aud is the origin with a path":             {jwtFor(t, audience+"/api/dac"), false},
		"it has no aud":                                 {jwtSigned(t, "ES384", map[string]any{"sub": "billing-api"}), false},
		"it is an opaque key":                           {"an-opaque-api-key", false},
		"it has a fourth part":                          {forTheChecker + ".extra", false},
		"a part is not base64url":                       {forTheChecker + "=", false},
		"a part is empty":                               {forTheChecker[:strings.LastIndex(forTheChecker, ".")+1], false},
		"it is longer than 16 KiB":                      {jwtSigned(t, "ES384", map[string]any{"aud": audience, "pad": strings.Repeat("a", maxTokenBytes)}), false},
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
	token := jwtFor(t, audience)

	got, err := (&fileToken{path: writeFile(t, dir, "bom", "\ufeff  "+token+"\r\n")}).Token(context.Background())
	if err != nil || got != token {
		t.Fatalf("Token = %q, %v; want the token without the byte-order mark or whitespace", got, err)
	}
	for name, path := range map[string]string{
		"empty":               writeFile(t, dir, "empty", " \n"),
		"longer than 16 KiB":  writeFile(t, dir, "long", strings.Repeat("a", maxTokenBytes+1)),
		"not text":            writeFile(t, dir, "binary", "\xff\xfe\xfd"),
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
		dir := t.TempDir()
		file := &fileToken{path: writeFile(t, dir, "token", "first")}
		read := func() string {
			token, err := file.Token(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return token
		}

		if got := read(); got != "first" {
			t.Fatalf("Token = %q", got)
		}
		writeFile(t, dir, "token", "second")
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

// checkTimeout is the timeout of the checks a provider in a test serves.
const checkTimeout = 2 * time.Second

// provider is the provider of a source's tokens, detected for the reason
// given, or named where it is "".
func provider(s TokenSource, detected string) *tokenProvider {
	return &tokenProvider{audience: audience, source: s, name: "aws", detected: detected, timeout: checkTimeout}
}

const onLambda = "AWS_LAMBDA_FUNCTION_NAME is set"

// refusing answers as a platform's SDK might when the platform refuses,
// with an error naming the account, which no log line may.
func refusing(context.Context) (string, error) {
	return "", errors.New("arn:aws:iam::123456789012:role/billing is not authorized")
}

func TestADetectedSourceWithNoTokenLeavesTheCheckWithoutOneAndWarnsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logged := captureLogs(t)
		src := answeringWith(refusing)
		p := provider(src, onLambda)

		for range 2 {
			if header, err := p.bearer(context.Background()); header != "" || err != nil {
				t.Fatalf("bearer = %q, %v; want no token and no error", header, err)
			}
		}
		if n := src.asked.Load(); n != 1 {
			t.Errorf("the source was asked %d times within a second, want once", n)
		}
		out := logged.String()
		if n := strings.Count(out, "no token from the detected source"); n != 1 || !strings.Contains(out, "source=aws") {
			t.Errorf("want one warning naming the source:\n%s", out)
		}
		if strings.Contains(out, "123456789012") {
			t.Errorf("the log carries the source's error:\n%s", out)
		}
	})
}

func TestAFailingDetectedSourceIsAskedAgainInTheBackgroundUntilItGivesAToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logged := captureLogs(t)
		src := answeringWith(refusing)
		p := provider(src, onLambda)
		p.bearer(context.Background())

		token := jwtFor(t, audience)
		src.answer.Store(func(context.Context) (string, error) { return token, nil })
		time.Sleep(retryDetected)
		if header, _ := p.bearer(context.Background()); header != "" {
			t.Fatalf("bearer = %q; want no token while the retry runs", header)
		}
		synctest.Wait()
		if header, err := p.bearer(context.Background()); header != "Bearer "+token || err != nil {
			t.Fatalf("bearer = %q, %v; want the token once the retry got it", header, err)
		}
		if out := logged.String(); !strings.Contains(out, "checks carry a token again") || strings.Contains(out, token) {
			t.Errorf("want the recovery logged, and no token:\n%s", out)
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
		p := provider(src, onLambda)

		start := time.Now()
		if header, err := p.bearer(context.Background()); header != "" || err != nil {
			t.Fatalf("bearer = %q, %v; want no token and no error", header, err)
		}
		if waited := time.Since(start); waited != checkTimeout/2 {
			t.Fatalf("the check waited %v, want %v", waited, checkTimeout/2)
		}
		start = time.Now()
		p.bearer(context.Background())
		if waited := time.Since(start); waited != 0 || src.asked.Load() != 1 {
			t.Fatalf("the next check waited %v after %d asks; want no wait, one ask", waited, src.asked.Load())
		}
		// The fetch the first check left ends at the timeout.
		time.Sleep(checkTimeout)
		synctest.Wait()
	})
}

func TestACallerThatStopsWaitingIsNotTheSourceFailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		p := provider(answeringWith(func(context.Context) (string, error) {
			<-release
			return "", errors.New("refused")
		}), onLambda)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		p.bearer(ctx)
		if !p.failing.IsZero() {
			t.Error("a check its caller cancelled marked the source failing")
		}
		close(release)
		synctest.Wait()
	})
}

func TestACheckWaitsForItsTokenNoLongerThanItsOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A source that ignores its context, as a hung file read does.
		release := make(chan struct{})
		src := answeringWith(func(context.Context) (string, error) {
			<-release
			return "", errors.New("released")
		})
		p := provider(src, "")

		var checks sync.WaitGroup
		for _, deadline := range []time.Duration{100 * time.Millisecond, 300 * time.Millisecond} {
			checks.Go(func() {
				ctx, cancel := context.WithTimeout(context.Background(), deadline)
				defer cancel()
				start := time.Now()
				if _, err := p.bearer(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("err = %v, want the check's deadline", err)
				}
				if waited := time.Since(start); waited != deadline {
					t.Errorf("a check with a %v deadline waited %v", deadline, waited)
				}
			})
		}
		checks.Wait()
		if n := src.asked.Load(); n != 1 {
			t.Errorf("the source was asked %d times, want one fetch for both checks", n)
		}
		close(release)
		synctest.Wait()
	})
}

func TestNoRetryStartsOnceTheClientIsClosing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		captureLogs(t)
		src := answeringWith(refusing)
		p := provider(src, onLambda)
		p.bearer(context.Background())
		p.wait()

		time.Sleep(retryDetected)
		p.bearer(context.Background())
		synctest.Wait()
		if n := src.asked.Load(); n != 1 {
			t.Errorf("the source was asked %d times after Close began, want no retry", n)
		}
	})
}

func TestANamedSourceWithNoTokenFailsTheCheck(t *testing.T) {
	logged := captureLogs(t)
	p := provider(answeringWith(func(context.Context) (string, error) { return "", errors.New("no credentials") }), "")
	if header, err := p.bearer(context.Background()); err == nil || header != "" {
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

// awsSettings are the settings of an environment that names aws.
func awsSettings(t *testing.T) settings {
	t.Helper()
	s, err := settingsFrom(lookupIn(map[string]string{
		"SENSIVE_DAC_URL":                 "https://dac.example.com",
		"SENSIVE_SERVICE_IDENTITY_SOURCE": "aws",
	}), nil, noFiles)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAPlatformNamedWithoutItsCompanionNamesTheModule(t *testing.T) {
	_, err := newClient(awsSettings(t))
	var refused *ConfigError
	if !errors.As(err, &refused) || refused.Variable != "SENSIVE_SERVICE_IDENTITY_SOURCE" ||
		!strings.Contains(err.Error(), "github.com/sensive-ai/sensive-go/aws") {
		t.Fatalf("err = %v, want a ConfigError naming the aws module", err)
	}
}

func TestACompanionThatMakesNoSourceIsRefused(t *testing.T) {
	registered(t, "aws", func(string) TokenSource { return nil })
	_, err := newClient(awsSettings(t))
	var refused *ConfigError
	if !errors.As(err, &refused) || refused.Variable != "SENSIVE_SERVICE_IDENTITY_SOURCE" {
		t.Fatalf("err = %v, want a ConfigError", err)
	}
}

func TestAPlatformsCompanionGivesTheChecksToken(t *testing.T) {
	c := newChecker(answering(allow(), nil))
	checkerURL := serve(t, c, nil)
	origin := strings.TrimSuffix(checkerURL, "/api/dac")
	var asked string
	registered(t, "aws", func(audience string) TokenSource {
		asked = audience
		return answeringWith(func(context.Context) (string, error) { return jwtFor(t, audience), nil })
	})
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": checkerURL, "SENSIVE_SERVICE_IDENTITY_SOURCE": "aws"})

	if result := client.CheckAccess(context.Background(), sampleRequest()); result.Source != SourceChecker {
		t.Fatalf("result = %+v", result)
	}
	got := <-c.arrived
	if asked != origin {
		t.Errorf("the source was made for %q, want the checker's origin %q", asked, origin)
	}
	if want := "Bearer " + jwtFor(t, origin); len(got.authorization) != 1 || got.authorization[0] != want {
		t.Errorf("sent authorization %q, want the companion's token", got.authorization)
	}
}

func TestTheCallersOwnAuthorizationIsNeverSent(t *testing.T) {
	c := newChecker(answering(allow(), nil))
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": serve(t, c, nil), "SENSIVE_SERVICE_IDENTITY_SOURCE": "none"})
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer the-callers-token", "x-request-id", "r-1")

	client.CheckAccess(ctx, sampleRequest())
	if got := <-c.arrived; len(got.authorization) != 0 {
		t.Errorf("sent authorization %q, want none", got.authorization)
	}
}

func TestATokenMeantForTLSIsNeverSentInClear(t *testing.T) {
	c := newChecker(answering(allow(), nil))
	// The checker serves plain gRPC, at a URL that asks for TLS, and a dial
	// option takes TLS away.
	checkerURL := strings.Replace(serve(t, c, nil), "http://", "https://", 1)
	origin := strings.TrimSuffix(checkerURL, "/api/dac")
	tokenFile := writeFile(t, t.TempDir(), "token", jwtFor(t, origin))
	client := clientFor(t, map[string]string{"SENSIVE_DAC_URL": checkerURL, "SENSIVE_SERVICE_IDENTITY_SOURCE": "file:" + tokenFile},
		grpc.WithTransportCredentials(insecure.NewCredentials()))

	result := client.CheckAccess(context.Background(), sampleRequest())
	if result.Allowed() || status.Code(result.Err) != codes.Unauthenticated {
		t.Fatalf("result = %+v, want DENY, the token refused an insecure transport", result)
	}
	select {
	case got := <-c.arrived:
		t.Errorf("a check reached the checker in clear, carrying %q", got.authorization)
	default:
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
