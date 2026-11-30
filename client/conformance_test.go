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
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The environment contract every Sensive SDK keeps, as cases, which the
// module ships in testdata.
type corpus struct {
	Environment []struct {
		Name     string            `json:"name"`
		Env      map[string]string `json:"env"`
		Files    map[string]string `json:"files"`
		Carries  []string          `json:"carries"`
		Settings *struct {
			Mode        string `json:"mode"`
			DACURL      string `json:"dac_url"`
			Environment string `json:"environment"`
			TimeoutMS   int64  `json:"timeout_ms"`
			TokenSource *struct {
				Kind     string `json:"kind"`
				Path     string `json:"path"`
				Audience string `json:"audience"`
				Detected bool   `json:"detected"`
				Reason   string `json:"reason"`
			} `json:"token_source"`
		} `json:"settings"`
		Refuses string `json:"refuses"`
	} `json:"environment"`
	Checks []struct {
		Name    string            `json:"name"`
		Env     map[string]string `json:"env"`
		Checker string            `json:"checker"`
		Waits   bool              `json:"waits"`
		Sent    *struct {
			Mode          string  `json:"mode"`
			Environment   string  `json:"environment"`
			Authorization *string `json:"authorization"`
		} `json:"sent"`
		Result struct {
			Decision string `json:"decision"`
			Token    bool   `json:"token"`
			Source   string `json:"source"`
		} `json:"result"`
	} `json:"checks"`
	Failures []struct {
		Name   string            `json:"name"`
		Env    map[string]string `json:"env"`
		Result struct {
			Decision string `json:"decision"`
			Token    bool   `json:"token"`
			Source   string `json:"source"`
		} `json:"result"`
	} `json:"failures"`
}

func readCorpus(t *testing.T) corpus {
	t.Helper()
	data, err := os.ReadFile("testdata/environment.json")
	if err != nil {
		t.Fatalf("the corpus (run the generate script): %v", err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEnvironmentConformance(t *testing.T) {
	for _, tc := range readCorpus(t).Environment {
		t.Run(tc.Name, func(t *testing.T) {
			// The case's host has its files and no other.
			read := func(path string) (string, bool) {
				text, ok := tc.Files[path]
				return text, ok
			}
			s, err := settingsFrom(lookupIn(tc.Env), tc.Carries, read)
			if tc.Refuses != "" {
				refused, ok := err.(*ConfigError)
				if !ok || refused.Variable != tc.Refuses {
					t.Fatalf("err = %v, want a refusal of %s", err, tc.Refuses)
				}
				return
			}
			if err != nil {
				t.Fatalf("settings: %v", err)
			}
			want := tc.Settings
			if string(s.mode) != want.Mode {
				t.Errorf("mode = %s, want %s", s.mode, want.Mode)
			}
			if s.mode == ModeDisabled {
				return
			}
			if s.dacURL != want.DACURL ||
				s.environment.String() != want.Environment || s.timeout.Milliseconds() != want.TimeoutMS {
				t.Errorf("settings = %+v, want %+v", s, *want)
			}
			source, wantSource := s.source, want.TokenSource
			if wantSource == nil {
				t.Fatal("the case names no token source")
			}
			if source.kind != wantSource.Kind || string(source.reason) != wantSource.Reason {
				t.Fatalf("token source = %+v, want %+v", source, *wantSource)
			}
			if source.kind != sourceNone && (source.path != wantSource.Path || source.audience != wantSource.Audience ||
				(source.detected != "") != wantSource.Detected) {
				t.Errorf("token source = %+v, want %+v", source, *wantSource)
			}
		})
	}
}

// tokens are the corpus's token placeholders, for a checker's origin:
// $TOKEN, a JWT signed by nothing the client checks whose aud is the
// origin, and the files that hold it, one for another audience, and a path
// where there is no file.
func tokens(t *testing.T, checkerURL string) *strings.Replacer {
	t.Helper()
	u, err := url.Parse(checkerURL)
	if err != nil {
		t.Fatal(err)
	}
	token := jwtFor(t, originOf(u))
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return strings.NewReplacer(
		"$CHECKER", checkerURL,
		"$TOKEN_FILE", write("token", token+"\n"),
		"$OTHER_TOKEN_FILE", write("other-token", jwtFor(t, "https://elsewhere.example.com")+"\n"),
		"$NO_TOKEN_FILE", filepath.Join(dir, "missing"),
		"$TOKEN", token,
	)
}

// jwtFor is a JWT for an audience, expiring in an hour, signed with a key
// nothing checks.
func jwtFor(t *testing.T, audience string) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"aud": audience,
		"sub": "billing-api",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("a key nothing checks"))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// fake answers a check as a case's checker does.
func fake(behavior string) func(ctx context.Context) (*accessv1.AccessCheckResponse, error) {
	decision := func(d accessv1.AccessDecision_Value) func(context.Context) (*accessv1.AccessCheckResponse, error) {
		return answering(&accessv1.AccessCheckResponse{Result: d.Enum(), DecisionToken: proto.String("decision-token")}, nil)
	}
	switch behavior {
	case "ALLOW":
		return decision(accessv1.AccessDecision_ALLOW)
	case "DENY":
		return decision(accessv1.AccessDecision_DENY)
	case "NO_DECISION":
		return answering(&accessv1.AccessCheckResponse{}, nil)
	case "ERROR":
		return answering(nil, status.Error(codes.Unavailable, "unavailable"))
	case "HANG":
		return func(ctx context.Context) (*accessv1.AccessCheckResponse, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	panic("unknown checker behavior " + behavior)
}

func TestCheckConformance(t *testing.T) {
	for _, tc := range readCorpus(t).Checks {
		t.Run(tc.Name, func(t *testing.T) {
			c := newChecker(fake(tc.Checker))
			// A check the client must not wait for is held unanswered until
			// it has returned.
			c.hold = !tc.Waits
			checkerURL := serve(t, c, nil)
			placeholders := tokens(t, checkerURL)
			env := map[string]string{}
			for name, value := range tc.Env {
				env[name] = placeholders.Replace(value)
			}
			client := clientFor(t, env)

			result := client.CheckAccess(context.Background(), sampleRequest())
			close(c.release)

			if result.Decision.String() != tc.Result.Decision || string(result.Source) != tc.Result.Source ||
				(result.DecisionToken != "") != tc.Result.Token {
				t.Errorf("result = %+v, want %+v", result, tc.Result)
			}
			if tc.Sent == nil {
				select {
				case got := <-c.arrived:
					t.Errorf("a check was sent: %v", got.request)
				default:
				}
				return
			}
			got := <-c.arrived
			if got.request.GetMode().String() != tc.Sent.Mode ||
				got.request.GetUsage().GetEnvironment().String() != tc.Sent.Environment {
				t.Errorf("sent mode %s, environment %s; want mode %s, environment %s",
					got.request.GetMode(), got.request.GetUsage().GetEnvironment(), tc.Sent.Mode, tc.Sent.Environment)
			}
			var want []string
			if tc.Sent.Authorization != nil {
				want = []string{placeholders.Replace(*tc.Sent.Authorization)}
			}
			if !slices.Equal(got.authorization, want) {
				t.Errorf("sent authorization %q, want %q", got.authorization, want)
			}
		})
	}
}

func TestFailureConformance(t *testing.T) {
	for _, tc := range readCorpus(t).Failures {
		t.Run(tc.Name, func(t *testing.T) {
			result := clientFor(t, tc.Env).Failed(errors.New("the owner lookup failed"))
			if result.Decision.String() != tc.Result.Decision || string(result.Source) != tc.Result.Source ||
				(result.DecisionToken != "") != tc.Result.Token {
				t.Errorf("result = %+v, want %+v", result, tc.Result)
			}
		})
	}
}
