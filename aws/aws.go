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

// Package sensiveaws gives the Sensive client the aws token source: a JWT
// that AWS STS signs for the service's own AWS identity, the role it runs
// as, from GetWebIdentityToken with the process's own AWS credentials. The
// deployment admits it as one of its service accounts, by the account's
// issuer and the principal's ARN as subject.
//
// Import it once, for its effect, in a service that runs on AWS:
//
//	import _ "github.com/sensive-ai/sensive-go/aws"
//
// SENSIVE_SERVICE_IDENTITY_SOURCE=aws then names the source, and where the
// variable is unset the client takes it on Lambda, ECS, EC2, or a
// Kubernetes pod with an AWS identity of its own. The package configures
// nothing: the AWS SDK finds the region and the credentials, from the
// environment, the shared configuration, or the platform.
package sensiveaws

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go/auth/bearer"
	sensiveclient "github.com/sensive-ai/sensive-go/client"
)

func init() {
	sensiveclient.RegisterTokenSource("aws", func(audience string) sensiveclient.TokenSource {
		return newToken(audience, nil)
	})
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

// refetchBeforeExpiry is how long before a token expires the next is
// fetched: half the life of STS's shortest token, so a one-minute token
// serves too.
const refetchBeforeExpiry = 30 * time.Second

// renewCredentialsBeforeExpiry is how long before they expire the
// process's AWS credentials are renewed. STS mints no token that outlives
// the session, and none shorter than a minute, so credentials kept to their
// last seconds would fail every check for that time, at every rotation.
const renewCredentialsBeforeExpiry = 5 * time.Minute

// fetchTimeout bounds one fetch of a token, which goes on when the check
// that began it stops waiting, so the next check finds it.
const fetchTimeout = 10 * time.Second

// token is the token for the checker's origin, held in the cache the AWS
// SDK's runtime holds its own bearer tokens in: one fetch serves every
// check waiting on it, and the next is fetched in the background once the
// wall clock is within refetchBeforeExpiry of the expiry STS gave, so a
// Lambda thawed past it fetches anew.
type token struct {
	held *bearer.TokenCache
}

// newToken is the source for an audience. The STS client is made on the
// first fetch, from the environment's region and credentials, with the
// options a test gives.
func newToken(audience string, options []func(*config.LoadOptions) error) *token {
	return &token{held: bearer.NewTokenCache(&stsToken{audience: audience, options: options}, func(o *bearer.TokenCacheOptions) {
		o.RefreshBeforeExpires = refetchBeforeExpiry
		o.RetrieveBearerTokenTimeout = fetchTimeout
	})}
}

// Token is the token. An error says what failed, and never carries a
// credential.
func (t *token) Token(ctx context.Context) (string, error) {
	held, err := t.held.RetrieveBearerToken(ctx)
	if err != nil {
		// The cache's own words around the fetch's error say nothing more.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return "", err
	}
	return held.Value, nil
}

// stsToken fetches a token from STS.
type stsToken struct {
	audience string
	options  []func(*config.LoadOptions) error

	mu     sync.Mutex
	client *sts.Client
}

// sts is the STS client, made once from the AWS SDK's own configuration.
func (s *stsToken) sts(ctx context.Context) (*sts.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	options := append([]func(*config.LoadOptions) error{
		config.WithCredentialsCacheOptions(func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = renewCredentialsBeforeExpiry
		}),
	}, s.options...)
	cfg, err := config.LoadDefaultConfig(ctx, options...)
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

// RetrieveBearerToken is one token and when it expires: in five minutes,
// or in one when the AWS session ends sooner. An answer that gives no
// expiry is held for no time.
func (s *stsToken) RetrieveBearerToken(ctx context.Context) (bearer.Token, error) {
	client, err := s.sts(ctx)
	if err != nil {
		return bearer.Token{}, err
	}
	out, err := s.ask(ctx, client, durationSeconds)
	var escalation *types.SessionDurationEscalationException
	if errors.As(err, &escalation) {
		out, err = s.ask(ctx, client, shortDurationSeconds)
	}
	if err != nil {
		return bearer.Token{}, described(err)
	}
	if aws.ToString(out.WebIdentityToken) == "" {
		return bearer.Token{}, errors.New("AWS STS answered with no token")
	}
	expires := time.Now()
	if out.Expiration != nil {
		expires = *out.Expiration
	}
	return bearer.Token{Value: *out.WebIdentityToken, CanExpire: true, Expires: expires}, nil
}

func (s *stsToken) ask(ctx context.Context, client *sts.Client, seconds int32) (*sts.GetWebIdentityTokenOutput, error) {
	return client.GetWebIdentityToken(ctx, &sts.GetWebIdentityTokenInput{
		Audience:         []string{s.audience},
		SigningAlgorithm: aws.String(signingAlgorithm),
		DurationSeconds:  aws.Int32(seconds),
	})
}

// described is STS's error, saying what to do where a deployment can do
// something.
func described(err error) error {
	var disabled *types.OutboundWebIdentityFederationDisabledException
	if errors.As(err, &disabled) {
		return errors.New("AWS STS: outbound web identity federation is off in this AWS account; turn it on with `aws iam enable-outbound-web-identity-federation`")
	}
	return fmt.Errorf("AWS STS: %w", err)
}
