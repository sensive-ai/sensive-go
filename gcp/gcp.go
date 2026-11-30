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

// Package sensivegcp gives the Sensive client the gcp token source: the
// identity token the GCP metadata server signs for the service account the
// service runs as. The deployment admits it as one of its service
// accounts, by Google's issuer and the service account's unique ID as
// subject.
//
// Import it once, for its effect, in a service that runs on GCP:
//
//	import _ "github.com/sensive-ai/sensive-go/gcp"
//
// SENSIVE_SERVICE_IDENTITY_SOURCE=gcp then names the source, and where the
// variable is unset the client takes it on Cloud Run, a Cloud Run job, App
// Engine or a Compute Engine instance. The package configures nothing.
package sensivegcp

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/compute/metadata"
	"github.com/golang-jwt/jwt/v5"
	sensiveclient "github.com/sensive-ai/sensive-go/client"
)

func init() {
	sensiveclient.RegisterTokenSource("gcp", func(audience string) sensiveclient.TokenSource {
		return newToken(audience)
	})
}

// refetchBeforeExpiry is how long before a token expires the next is
// fetched, in the background: Google's auth library's own margin for the
// metadata server's identity tokens, which live an hour.
const refetchBeforeExpiry = 5 * time.Minute

// token is the identity token for the checker's origin, held in Google's
// auth library's cache, which fetches the next before it expires. Only the
// metadata server is asked, never a key file or a person's own
// credentials, which Application Default Credentials would also find.
type token struct {
	held auth.TokenProvider
}

// newToken is the source for an audience.
func newToken(audience string) *token {
	return &token{held: auth.NewCachedTokenProvider(
		&identity{audience: audience},
		&auth.CachedTokenProviderOptions{ExpireEarly: refetchBeforeExpiry},
	)}
}

// Token is the token. An error never carries a token.
func (t *token) Token(ctx context.Context) (string, error) {
	held, err := t.held.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("the GCP metadata server: %w", err)
	}
	return held.Value, nil
}

// identity fetches an identity token from the metadata server, as Google's
// auth library fetches one for its idtoken credentials on Compute Engine,
// in the full format.
type identity struct {
	audience string
}

// Token is one identity token for the audience, and the expiry it names,
// from the metadata package's default client.
func (i *identity) Token(ctx context.Context) (*auth.Token, error) {
	query := url.Values{"audience": {i.audience}, "format": {"full"}}
	value, err := metadata.GetWithContext(ctx, "instance/service-accounts/default/identity?"+query.Encode())
	if err != nil {
		return nil, err
	}
	// The cache holds a token until its expiry, which only the token
	// names. The parser's error, which may quote it, is dropped.
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(value, claims); err != nil && !errors.Is(err, jwt.ErrTokenUnverifiable) {
		return nil, errors.New("the answer is not a JWT")
	}
	expiry, err := claims.GetExpirationTime()
	if err != nil || expiry == nil {
		return nil, errors.New("the token names no expiry")
	}
	return &auth.Token{Value: value, Type: "Bearer", Expiry: expiry.Time}, nil
}
