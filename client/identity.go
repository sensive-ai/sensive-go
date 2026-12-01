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
	"fmt"
	"regexp"
)

// Platform is a platform a service can take its identity from, as a
// platform module describes it: how to tell the service runs there, and how
// to fetch a token. The client does the rest: it holds the token until
// shortly before it expires, fetching the next in the background, checks it
// before sending it, holds a refusal for a second, and waits for a fetch no
// longer than a check's timeout.
type Platform struct {
	// Name is how SENSIVE_SERVICE_IDENTITY_SOURCE names the platform, and how
	// the log does: lowercase letters, digits and hyphens, such as "aws".
	Name string
	// Detect says why the service runs on the platform, or "" where it does
	// not, from the host alone, never the network. On Kubernetes, where a
	// platform's credentials may be the node's, which every pod on it
	// shares, it says "" unless the pod has an identity of its own.
	Detect func(Host) string
	// Fetch fetches a token for the audience, the checker's origin: a JWT
	// the platform signs for the service, whose exp says how long the client
	// may hold it. The client calls it once at a time, with a context its
	// timeout bounds. Its error never carries a token.
	Fetch func(ctx context.Context, audience string) (string, error)
}

// Host is what a platform's detection reads: the process's environment and
// the host's files.
type Host interface {
	// Getenv is a variable's value, trimmed; "" when it is unset.
	Getenv(name string) string
	// ReadFile is the text of a small regular file on the host, and whether
	// there was one to read.
	ReadFile(path string) (string, bool)
}

// Identity is what a service's checks may carry as its identity: the
// platforms the service takes a token from, of which the client takes the
// one it runs on. FromEnv requires one, so a service that has not chosen
// does not build.
type Identity struct {
	platforms []Platform
}

// NewIdentity is the identity of one platform. A platform module's Identity
// function returns it, such as sensiveaws.Identity().
func NewIdentity(p Platform) Identity {
	return Identity{platforms: []Platform{p}}
}

// Detect is the identity of whichever of the given platforms the service
// runs on, which the client finds when it is configured. Where it runs on
// none of them, checks carry no token; where it seems to run on more than
// one, none either, and the client warns that the environment should name
// one.
func Detect(identities ...Identity) Identity {
	var platforms []Platform
	for _, id := range identities {
		platforms = append(platforms, id.platforms...)
	}
	return Identity{platforms: platforms}
}

// NoIdentity is the identity of no platform: a check carries the token a
// file holds, the Sensive token file a Kubernetes pod mounts or the file
// SENSIVE_SERVICE_IDENTITY_SOURCE names, and otherwise no credential.
func NoIdentity() Identity {
	return Identity{}
}

// platformName is what a platform may be named: never a name the variable
// already gives a meaning.
var platformName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// check is what is wrong with the identity's platforms, if anything: a
// name that is not lowercase letters, digits and hyphens, or is one of the
// variable's own words, a name given twice, or no Detect or Fetch.
func (id Identity) check() error {
	seen := map[string]bool{}
	for _, p := range id.platforms {
		switch {
		case !platformName.MatchString(p.Name) || p.Name == sourceNone || p.Name == sourceFile:
			return fmt.Errorf("sensive: a platform's name is %q, want lowercase letters, digits and hyphens, and not none or file", p.Name)
		case seen[p.Name]:
			return fmt.Errorf("sensive: the %s platform is given twice", p.Name)
		case p.Detect == nil || p.Fetch == nil:
			return fmt.Errorf("sensive: the %s platform has no Detect or no Fetch", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// names are the identity's platforms' names, in order.
func (id Identity) names() []string {
	names := make([]string, len(id.platforms))
	for i, p := range id.platforms {
		names[i] = p.Name
	}
	return names
}
