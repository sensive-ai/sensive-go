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
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	sensiveclient "github.com/sensive-ai/sensive-go/client"
	accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const audience = "https://dac.example.com"

// jwtFor is the identity token the stand-in gives for an audience: the same
// for every call, expiring in 2100, whose signature nothing here checks.
func jwtFor(audience string) string {
	part := func(v any) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return part(map[string]string{"alg": "RS256"}) + "." +
		part(map[string]any{"aud": audience, "exp": 4102444800}) + ".c2lnbmF0dXJl"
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
		_, _ = w.Write([]byte(jwtFor(r.URL.Query().Get("audience"))))
	}))
	t.Cleanup(server.Close)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(server.URL, "http://"))
	return &asked
}

func TestATokenIsAskedForTheCheckersOrigin(t *testing.T) {
	asked := metadataServer(t, http.StatusOK)
	if token, err := fetch(context.Background(), audience); err != nil || token != jwtFor(audience) {
		t.Fatalf("fetch = %q, %v; want the metadata server's token for %s", token, err, audience)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the metadata server was asked %d times, want once", n)
	}
}

func TestARefusalSaysTheMetadataServerRefused(t *testing.T) {
	metadataServer(t, http.StatusForbidden)
	_, err := fetch(context.Background(), audience)
	if err == nil || !strings.Contains(err.Error(), "the GCP metadata server") {
		t.Fatalf("err = %v, want one naming the metadata server", err)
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
			len(tc.Carries) != 1 || tc.Carries[0] != "gcp" {
			continue
		}
		if _, ok := tc.Files["/var/run/secrets/sensive.ai/serviceaccount/token"]; ok {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			source := tc.Settings.TokenSource
			want := source.Kind == "gcp" || source.Reason == "http"
			if got := detect(caseHost{env: tc.Env, files: tc.Files}); (got != "") != want {
				t.Errorf("detect = %q, want detected: %v", got, want)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no case asks the gcp platform alone")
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

func TestTheIdentityGivesTheClientsChecksTheMetadataServersToken(t *testing.T) {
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
	origin := "http://" + lis.Addr().String()
	// On Cloud Run, the client detects GCP.
	t.Setenv("SENSIVE_DAC_URL", origin+"/api/dac")
	t.Setenv("SENSIVE_MODE", "ENFORCED")
	t.Setenv("SENSIVE_SERVICE_IDENTITY_SOURCE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("K_SERVICE", "billing-api")

	client, err := sensiveclient.FromEnv(Identity())
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if result := client.CheckAccess(context.Background(), &accessv1.AccessCheckRequest{}); !result.Allowed() {
		t.Fatalf("result = %+v", result)
	}
	if got := <-c.carried; len(got) != 1 || got[0] != "Bearer "+jwtFor(origin) {
		t.Errorf("the check carried %q, want the metadata server's token for %s", got, origin)
	}
}
