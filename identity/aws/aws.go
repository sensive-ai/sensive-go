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

// Package sensiveaws is the aws identity of the Sensive client: a JWT that
// AWS STS signs for the service's own AWS identity, the role it runs as,
// from GetWebIdentityToken with the process's own AWS credentials. The
// deployment admits it as one of its service accounts, by the account's
// issuer and the principal's ARN as subject.
//
// A service that runs on AWS passes it to the client:
//
//	client, err := sensiveclient.FromEnv(sensiveaws.Identity())
//
// The client takes it where the service runs on Lambda, ECS or EC2, or in a
// Kubernetes pod with an AWS identity of its own; it holds the token, and
// SENSIVE_SERVICE_IDENTITY_SOURCE=aws makes it strict. The package
// configures nothing: the AWS SDK finds the region and the credentials,
// from the environment, the shared configuration, or the platform.
package sensiveaws

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	sensiveclient "github.com/sensive-ai/sensive-go/client"
)

// Identity is the aws identity: the platform's detection, and the STS
// client the tokens are fetched with, made on the first fetch.
func Identity() sensiveclient.Identity {
	s := &stsTokens{}
	return sensiveclient.NewIdentity(sensiveclient.Platform{Name: "aws", Detect: detect, Fetch: s.fetch})
}

// variables are what AWS sets for what it runs: Lambda, ECS, and a web
// identity.
var variables = []string{"AWS_LAMBDA_FUNCTION_NAME", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_WEB_IDENTITY_TOKEN_FILE"}

// podVariables give a Kubernetes pod an AWS identity of its own: IRSA, and
// EKS Pod Identity.
var podVariables = []string{"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI"}

// firmware is the file that names an EC2 instance's maker.
const firmware = "/sys/class/dmi/id/sys_vendor"

// detect says why the service runs on AWS: a variable AWS sets for what it
// runs, or an EC2 instance's firmware. On Kubernetes only a pod's own
// identity counts, never the node's, which every pod on it shares.
func detect(h sensiveclient.Host) string {
	if h.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		for _, name := range podVariables {
			if h.Getenv(name) != "" {
				return "the pod's own: " + name + " is set"
			}
		}
		return ""
	}
	for _, name := range variables {
		if h.Getenv(name) != "" {
			return name + " is set"
		}
	}
	if text, ok := h.ReadFile(firmware); ok && strings.TrimSpace(text) == "Amazon EC2" {
		return firmware + " names Amazon EC2"
	}
	return ""
}

// signingAlgorithm is the algorithm STS signs with: ES384, which AWS
// recommends over RS256, and which the deployment's verifier accepts.
const signingAlgorithm = "ES384"

// durationSeconds is a token's life: STS's own default, and the most AWS's
// example policy allows. It is sent, not left to the default, so a policy
// that bounds sts:DurationSeconds finds the key it names.
const durationSeconds = 300

// shortDurationSeconds is a token's life when the caller's AWS session
// ends before durationSeconds would: STS's least. A session's last
// minutes, before its credentials are renewed, still yield a token.
const shortDurationSeconds = 60

// renewCredentialsBeforeExpiry is how long before they expire the
// process's AWS credentials are renewed. STS mints no token that outlives
// the session, and none shorter than a minute, so credentials kept to their
// last seconds would fail every check for that time, at every rotation.
const renewCredentialsBeforeExpiry = 5 * time.Minute

// stsTokens fetches tokens from STS, with a client made once.
type stsTokens struct {
	mu     sync.Mutex
	client *sts.Client
}

// sts is the STS client, made once from the AWS SDK's own configuration.
func (s *stsTokens) sts(ctx context.Context) (*sts.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithCredentialsCacheOptions(func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = renewCredentialsBeforeExpiry
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("AWS STS: the AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		// An EC2 instance that names no region has it in its metadata,
		// where the AWS SDKs in other languages find it.
		if region, err := imds.NewFromConfig(cfg).GetRegion(ctx, nil); err == nil {
			cfg.Region = region.Region
		}
	}
	if cfg.Region == "" {
		return nil, errors.New("AWS STS: no AWS region; set AWS_REGION")
	}
	s.client = sts.NewFromConfig(cfg)
	return s.client, nil
}

// fetch is one token for the audience: for five minutes, or for one when
// the AWS session ends sooner. An error says what failed, and never
// carries a credential.
func (s *stsTokens) fetch(ctx context.Context, audience string) (string, error) {
	client, err := s.sts(ctx)
	if err != nil {
		return "", err
	}
	out, err := ask(ctx, client, audience, durationSeconds)
	if _, ok := errors.AsType[*types.SessionDurationEscalationException](err); ok {
		out, err = ask(ctx, client, audience, shortDurationSeconds)
	}
	if err != nil {
		return "", described(err)
	}
	if aws.ToString(out.WebIdentityToken) == "" {
		return "", errors.New("AWS STS answered with no token")
	}
	return *out.WebIdentityToken, nil
}

// ask asks STS for one token for the audience, lasting seconds.
func ask(ctx context.Context, client *sts.Client, audience string, seconds int32) (*sts.GetWebIdentityTokenOutput, error) {
	return client.GetWebIdentityToken(ctx, &sts.GetWebIdentityTokenInput{
		Audience:         []string{audience},
		SigningAlgorithm: aws.String(signingAlgorithm),
		DurationSeconds:  aws.Int32(seconds),
	})
}

// described is STS's error, saying what to do where a deployment can do
// something.
func described(err error) error {
	if _, ok := errors.AsType[*types.OutboundWebIdentityFederationDisabledException](err); ok {
		return errors.New("AWS STS: outbound web identity federation is off in this AWS account; turn it on with `aws iam enable-outbound-web-identity-federation`")
	}
	return fmt.Errorf("AWS STS: %w", err)
}
