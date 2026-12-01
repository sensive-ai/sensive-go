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

package sensiveaws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	sensiveclient "github.com/sensive-ai/sensive-go/client"
	accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const audience = "https://dac.example.com"

// jwtFor is a JWT STS signed for an audience, the same for every call,
// whose signature nothing here checks, expiring in 2100.
func jwtFor(audience string) string {
	part := func(v any) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return part(map[string]string{"alg": "ES384"}) + "." +
		part(map[string]any{"aud": audience, "exp": 4102444800}) + ".c2lnbmF0dXJl"
}

// fakeSTS is a stand-in for AWS STS's GetWebIdentityToken: it answers each
// request with the next of its answers, a token or an error's code, and
// keeps what each asked for.
type fakeSTS struct {
	mu      sync.Mutex
	answers []string // "token", or an error's code
	asked   []url.Values
}

func (s *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.asked = append(s.asked, r.PostForm)
	answer := "token"
	if len(s.answers) > 0 {
		answer, s.answers = s.answers[0], s.answers[1:]
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/xml")
	if answer != "token" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>refused</Message></Error><RequestId>r-1</RequestId></ErrorResponse>`, answer)
		return
	}
	fmt.Fprintf(w, `<GetWebIdentityTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetWebIdentityTokenResult><WebIdentityToken>%s</WebIdentityToken><Expiration>%s</Expiration></GetWebIdentityTokenResult><ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata></GetWebIdentityTokenResponse>`,
		jwtFor(r.PostForm.Get("Audience.member.1")), time.Now().Add(5*time.Minute).UTC().Format(time.RFC3339))
}

func (s *fakeSTS) requests() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.asked...)
}

// stubbed points the AWS SDK at a stand-in STS, with static credentials
// and a region, and away from the host's own AWS configuration.
func stubbed(t *testing.T, answers ...string) *fakeSTS {
	t.Helper()
	stub := &fakeSTS{answers: answers}
	server := httptest.NewServer(stub)
	t.Cleanup(server.Close)
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL_STS":        server.URL,
		"AWS_REGION":                  "us-east-1",
		"AWS_ACCESS_KEY_ID":           "AKIDEXAMPLE",
		"AWS_SECRET_ACCESS_KEY":       "secret",
		"AWS_SESSION_TOKEN":           "",
		"AWS_PROFILE":                 "",
		"AWS_CONFIG_FILE":             t.TempDir() + "/config",
		"AWS_SHARED_CREDENTIALS_FILE": t.TempDir() + "/credentials",
		"AWS_EC2_METADATA_DISABLED":   "true",
	} {
		t.Setenv(name, value)
	}
	return stub
}

func TestATokenIsAskedForTheCheckersOrigin(t *testing.T) {
	stub := stubbed(t)
	token, err := (&stsTokens{}).fetch(context.Background(), audience)
	if err != nil || token != jwtFor(audience) {
		t.Fatalf("fetch = %q, %v", token, err)
	}
	asked := stub.requests()
	if len(asked) != 1 {
		t.Fatalf("STS was asked %d times, want once", len(asked))
	}
	for name, want := range map[string]string{
		"Action":            "GetWebIdentityToken",
		"Audience.member.1": audience,
		"Audience.member.2": "",
		"SigningAlgorithm":  "ES384",
		"DurationSeconds":   "300",
	} {
		if got := asked[0].Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestASessionEndingSoonGetsAOneMinuteToken(t *testing.T) {
	stub := stubbed(t, "SessionDurationEscalationException")
	if _, err := (&stsTokens{}).fetch(context.Background(), audience); err != nil {
		t.Fatal(err)
	}
	asked := stub.requests()
	if len(asked) != 2 || asked[1].Get("DurationSeconds") != "60" {
		t.Fatalf("STS was asked %v; want five minutes, then one", asked)
	}
}

func TestFederationTurnedOffSaysHowToTurnItOn(t *testing.T) {
	stubbed(t, "OutboundWebIdentityFederationDisabledException")
	_, err := (&stsTokens{}).fetch(context.Background(), audience)
	if err == nil || !strings.Contains(err.Error(), "aws iam enable-outbound-web-identity-federation") {
		t.Fatalf("err = %v, want the command that turns federation on", err)
	}
}

func TestNoRegionSaysSo(t *testing.T) {
	stubbed(t)
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	_, err := (&stsTokens{}).fetch(context.Background(), audience)
	if err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
		t.Fatalf("err = %v, want one naming AWS_REGION", err)
	}
}

// caseHost is the host an environment case describes: its variables, and
// its files and no other.
type caseHost struct {
	env, files map[string]string
}

func (h caseHost) Getenv(name string) string { return strings.TrimSpace(h.env[name]) }

func (h caseHost) ReadFile(path string) (string, bool) {
	text, ok := h.files[path]
	return text, ok
}

func TestDetectionFollowsTheContract(t *testing.T) {
	data, err := os.ReadFile("testdata/environment.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Environment []struct {
			Name     string            `json:"name"`
			Env      map[string]string `json:"env"`
			Files    map[string]string `json:"files"`
			Carries  []string          `json:"carries"`
			Settings *struct {
				TokenSource *struct {
					Kind   string `json:"kind"`
					Reason string `json:"reason"`
				} `json:"token_source"`
			} `json:"settings"`
		} `json:"environment"`
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, tc := range corpus.Environment {
		// The cases where detection asks this platform alone.
		if tc.Settings == nil || tc.Settings.TokenSource == nil || strings.TrimSpace(tc.Env["SENSIVE_SERVICE_IDENTITY_SOURCE"]) != "" ||
			len(tc.Carries) != 1 || tc.Carries[0] != "aws" {
			continue
		}
		if _, ok := tc.Files["/var/run/secrets/sensive.ai/serviceaccount/token"]; ok {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			source := tc.Settings.TokenSource
			want := source.Kind == "aws" || source.Reason == "http"
			if got := detect(caseHost{env: tc.Env, files: tc.Files}); (got != "") != want {
				t.Errorf("detect = %q, want detected: %v", got, want)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no case asks the aws platform alone")
	}
}

// checker is a Dynamic Access Checker that keeps the authorization each
// check carries.
type checker struct {
	accessv1.UnimplementedAuthorizationServiceServer
	carried chan []string
}

func (c *checker) CheckAccess(ctx context.Context, _ *accessv1.AccessCheckRequest) (*accessv1.AccessCheckResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	c.carried <- md.Get("authorization")
	return &accessv1.AccessCheckResponse{Result: accessv1.AccessDecision_ALLOW.Enum(), DecisionToken: proto.String("t")}, nil
}

func TestTheIdentityGivesTheClientsChecksSTSsToken(t *testing.T) {
	stubbed(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &checker{carried: make(chan []string, 1)}
	server := grpc.NewServer()
	accessv1.RegisterAuthorizationServiceServer(server, c)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	origin := "http://" + lis.Addr().String()
	// On Lambda, the client detects AWS.
	t.Setenv("SENSIVE_DAC_URL", origin+"/api/dac")
	t.Setenv("SENSIVE_MODE", "ENFORCED")
	t.Setenv("SENSIVE_SERVICE_IDENTITY_SOURCE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "billing-api")

	client, err := sensiveclient.FromEnv(Identity())
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if result := client.CheckAccess(context.Background(), &accessv1.AccessCheckRequest{}); !result.Allowed() {
		t.Fatalf("result = %+v", result)
	}
	if got := <-c.carried; len(got) != 1 || got[0] != "Bearer "+jwtFor(origin) {
		t.Errorf("the check carried %q, want STS's token for %s", got, origin)
	}
}
