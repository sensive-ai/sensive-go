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

// Package sensivegcp is the gcp identity of the Sensive client: the
// identity token the GCP metadata server signs for the service account the
// service runs as. The deployment admits it as one of its service accounts,
// by Google's issuer and the service account's unique ID as subject.
//
// A service that runs on GCP passes it to the client:
//
//	client, err := sensiveclient.FromEnv(sensivegcp.Identity())
//
// The client takes it where the service runs on Cloud Run, a Cloud Run
// job, App Engine or a Compute Engine instance, and never on Kubernetes
// unless SENSIVE_SERVICE_IDENTITY_SOURCE=gcp names it, since there the
// metadata server may answer for the node. Only the metadata server is
// asked, never a key file or a person's own credentials, which Application
// Default Credentials would also find.
package sensivegcp

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"cloud.google.com/go/compute/metadata"
	sensiveclient "github.com/sensive-ai/sensive-go/client"
)

// Identity is the gcp identity: the platform's detection, and the metadata
// server's identity tokens.
func Identity() sensiveclient.Identity {
	return sensiveclient.NewIdentity(sensiveclient.Platform{Name: "gcp", Detect: detect, Fetch: fetch})
}

// variables are what Google sets for what it runs: Cloud Run, Cloud Run
// jobs, and App Engine.
var variables = []string{"K_SERVICE", "CLOUD_RUN_JOB", "GAE_SERVICE"}

// firmware is the file that names a Compute Engine instance's product.
const firmware = "/sys/class/dmi/id/product_name"

// detect says why the service runs on GCP: a variable Google sets for what
// it runs, or a Compute Engine instance's firmware. Never on Kubernetes,
// where without Workload Identity the metadata server answers for the
// node, whose identity every pod on it shares.
func detect(h sensiveclient.Host) string {
	if h.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return ""
	}
	for _, name := range variables {
		if h.Getenv(name) != "" {
			return name + " is set"
		}
	}
	if text, ok := h.ReadFile(firmware); ok && strings.TrimSpace(text) == "Google Compute Engine" {
		return firmware + " names Google Compute Engine"
	}
	return ""
}

// fetch is one identity token for the audience, in the full format, from
// the metadata package's default client. An error never carries a token.
func fetch(ctx context.Context, audience string) (string, error) {
	query := url.Values{"audience": {audience}, "format": {"full"}}
	token, err := metadata.GetWithContext(ctx, "instance/service-accounts/default/identity?"+query.Encode())
	if err != nil {
		return "", fmt.Errorf("the GCP metadata server: %w", err)
	}
	return token, nil
}
