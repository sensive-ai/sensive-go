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

package sensivegcp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	sensiveclient "github.com/sensive-ai/sensive-go/client"
	accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const audience = "https://dac.example.com"

// jwtFor is an identity token for an audience, expiring in an hour, signed
// with a key nothing checks.
func jwtFor(t *testing.T, audience string) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"aud": audience,
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("a key nothing checks"))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// metadataServer stands in for the GCP metadata server's identity
// endpoint, answering with status, and counting the requests that ask as
// Google's library must.
func metadataServer(t *testing.T, status int) *atomic.Int32 {
	t.Helper()
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/identity" ||
			r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Query().Get("format") != "full" {
			http.NotFound(w, r)
			return
		}
		asked.Add(1)
		if status != http.StatusOK {
			http.Error(w, "the service account is not allowed", status)
			return
		}
		_, _ = w.Write([]byte(jwtFor(t, r.URL.Query().Get("audience"))))
	}))
	t.Cleanup(server.Close)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(server.URL, "http://"))
	return &asked
}

func TestATokenIsAskedForTheCheckersOriginAndHeld(t *testing.T) {
	asked := metadataServer(t, http.StatusOK)
	source := newToken(audience)

	var first string
	for range 3 {
		token, err := source.Token(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = token
		}
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
			t.Fatal(err)
		}
		if aud, _ := claims.GetAudience(); len(aud) != 1 || aud[0] != audience || token != first {
			t.Fatalf("Token's audience is %v; want %s, and the token held", aud, audience)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the metadata server was asked %d times, want once", n)
	}
}

func TestARefusalSaysTheMetadataServerRefused(t *testing.T) {
	metadataServer(t, http.StatusForbidden)
	_, err := newToken(audience).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the GCP metadata server") {
		t.Fatalf("err = %v, want one naming the metadata server", err)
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
	metadataServer(t, http.StatusOK)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &checker{carried: make(chan []string, 1)}
	server := grpc.NewServer()
	accessv1.RegisterAuthorizationServiceServer(server, c)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	t.Setenv("SENSIVE_DAC_URL", "http://"+lis.Addr().String()+"/api/dac")
	t.Setenv("SENSIVE_MODE", "ENFORCED")
	t.Setenv("SENSIVE_SERVICE_IDENTITY_SOURCE", "gcp")

	client, err := sensiveclient.FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if result := client.CheckAccess(context.Background(), &accessv1.AccessCheckRequest{}); !result.Allowed() {
		t.Fatalf("result = %+v", result)
	}
	if got := <-c.carried; len(got) != 1 || !strings.HasPrefix(got[0], "Bearer ") {
		t.Errorf("the check carried %q, want the metadata server's token", got)
	}
}
