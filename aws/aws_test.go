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
	"runtime"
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
// whose signature and expiry nothing here checks.
func jwtFor(audience string) string {
	part := func(v any) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return part(map[string]string{"alg": "ES384"}) + "." +
		part(map[string]any{"aud": audience, "exp": 4102444800}) + ".c2lnbmF0dXJl"
}

// fakeSTS is a stand-in for AWS STS's GetWebIdentityToken: it answers each
// request with the next of its answers, and keeps what each asked for.
type fakeSTS struct {
	mu       sync.Mutex
	answers  []string // "token", "soon" (one expiring in 25 seconds), or an error's code
	asked    []url.Values
	answered int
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
	defer func() {
		s.mu.Lock()
		s.answered++
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/xml")
	life := 5 * time.Minute
	switch answer {
	case "token":
	case "soon":
		life = 25 * time.Second
	default:
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>refused</Message></Error><RequestId>r-1</RequestId></ErrorResponse>`, answer)
		return
	}
	fmt.Fprintf(w, `<GetWebIdentityTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetWebIdentityTokenResult><WebIdentityToken>%s</WebIdentityToken><Expiration>%s</Expiration></GetWebIdentityTokenResult><ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata></GetWebIdentityTokenResponse>`,
		jwtFor(r.PostForm.Get("Audience.member.1")), time.Now().Add(life).UTC().Format(time.RFC3339))
}

func (s *fakeSTS) requests() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.asked...)
}

// settled reports whether every request has had its answer.
func (s *fakeSTS) settled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.answered == len(s.asked)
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

func TestATokenIsAskedForTheCheckersOriginAndHeld(t *testing.T) {
	stub := stubbed(t)
	source := newToken(audience, holdRefusal)

	for range 3 {
		token, err := source.Token(context.Background())
		if err != nil || token != jwtFor(audience) {
			t.Fatalf("Token = %q, %v", token, err)
		}
	}
	asked := stub.requests()
	if len(asked) != 1 {
		t.Fatalf("STS was asked %d times, want once", len(asked))
	}
	for name, want := range map[string]string{
		"Action":            "GetWebIdentityToken",
		"Audience.member.1": audience,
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
	if _, err := newToken(audience, holdRefusal).Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	asked := stub.requests()
	if len(asked) != 2 || asked[1].Get("DurationSeconds") != "60" {
		t.Fatalf("STS was asked %v; want five minutes, then one", asked)
	}
}

func TestFederationTurnedOffSaysHowToTurnItOn(t *testing.T) {
	stubbed(t, "OutboundWebIdentityFederationDisabledException")
	_, err := newToken(audience, holdRefusal).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "aws iam enable-outbound-web-identity-federation") {
		t.Fatalf("err = %v, want the command that turns federation on", err)
	}
}

func TestNoRegionSaysSo(t *testing.T) {
	stubbed(t)
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	_, err := newToken(audience, holdRefusal).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
		t.Fatalf("err = %v, want one naming AWS_REGION", err)
	}
}

func TestARefusalIsHeldSoTheChecksAfterItFailWithItAndDoNotAskSTS(t *testing.T) {
	stub := stubbed(t, "AccessDenied")
	// An hour's hold, so the test holds whatever the machine's speed.
	source := newToken(audience, time.Hour)

	var checks sync.WaitGroup
	errs := make(chan error, 4)
	for range 3 {
		checks.Go(func() {
			_, err := source.Token(context.Background())
			errs <- err
		})
	}
	checks.Wait()
	_, err := source.Token(context.Background())
	errs <- err
	close(errs)
	for err := range errs {
		if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
			t.Errorf("err = %v, want STS's refusal", err)
		}
	}
	if n := len(stub.requests()); n != 1 {
		t.Errorf("STS was asked %d times, want once", n)
	}
}

func TestARefusalOfABackgroundRefreshIsHeldToo(t *testing.T) {
	refusals := make([]string, 100)
	for i := range refusals {
		refusals[i] = "AccessDenied"
	}
	// A token inside the last 30 seconds of its life, which the cache serves
	// while it asks STS for the next in the background, and STS refusing.
	stub := stubbed(t, append([]string{"soon"}, refusals...)...)
	source := newToken(audience, time.Hour)
	check := func() {
		t.Helper()
		if token, err := source.Token(context.Background()); err != nil || token != jwtFor(audience) {
			t.Fatalf("Token = %q, %v; want the token still held", token, err)
		}
	}

	// The first check fetches the token; the second begins a refresh, which
	// STS refuses.
	check()
	check()
	for len(stub.requests()) < 2 || !stub.settled() {
		runtime.Gosched()
	}
	// Unheld, each check after it would begin another, which reaches STS
	// within moments.
	for range 20 {
		check()
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(stub.requests()); n != 2 {
		t.Errorf("STS was asked %d times, want the token and one refresh", n)
	}
}

func TestSTSIsAskedAgainOnceTheHoldOnARefusalHasPassed(t *testing.T) {
	stub := stubbed(t, "AccessDenied")
	source := newToken(audience, 0)

	if _, err := source.Token(context.Background()); err == nil {
		t.Fatal("want STS's refusal")
	}
	if token, err := source.Token(context.Background()); err != nil || token != jwtFor(audience) {
		t.Fatalf("Token = %q, %v; want STS's token", token, err)
	}
	if n := len(stub.requests()); n != 2 {
		t.Errorf("STS was asked %d times, want twice", n)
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

func TestImportingThePackageGivesTheClientsChecksTheToken(t *testing.T) {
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
	t.Setenv("SENSIVE_DAC_URL", origin+"/api/dac")
	t.Setenv("SENSIVE_MODE", "ENFORCED")
	t.Setenv("SENSIVE_SERVICE_IDENTITY_SOURCE", "aws")

	client, err := sensiveclient.FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	result := client.CheckAccess(context.Background(), &accessv1.AccessCheckRequest{})
	if !result.Allowed() {
		t.Fatalf("result = %+v", result)
	}
	if got := <-c.carried; len(got) != 1 || got[0] != "Bearer "+jwtFor(origin) {
		t.Errorf("the check carried %q, want STS's token for %s", got, origin)
	}
}
