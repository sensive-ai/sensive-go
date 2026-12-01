# sensive-go/identity/gcp

The `gcp` identity of the Sensive Go client, imported as `sensivegcp`. With
it, every access check a service sends carries an identity token Google
signs for the service account the service runs as, and the service's
Sensive deployment admits it as one of its service accounts. No API key is
issued or stored.

The token comes from the GCP metadata server, which Google's own Go
library, `cloud.google.com/go/compute/metadata`, asks. Only the metadata
server is asked, never a key file or a person's own credentials, which
Application Default Credentials would also find. This module only says how
to tell a service runs on GCP and how to fetch a token; the client does
everything else: holding the token and fetching the next before it
expires, its audience, and the checks that keep it from going anywhere but
the deployment's checker
([the client's README](../../client/README.md#your-services-identity)).

## Use

Add the module, and pass its identity to the client:

```bash
go get github.com/sensive-ai/sensive-go/identity/gcp
```

```go
import (
    sensiveclient "github.com/sensive-ai/sensive-go/client"
    sensivegcp "github.com/sensive-ai/sensive-go/identity/gcp"
)

client, err := sensiveclient.FromEnv(sensivegcp.Identity())
```

`sensivegrpc.FromEnv` takes it the same way, as its first argument. A
service that runs on GCP and elsewhere passes it among the others, in
`sensiveclient.Detect(sensivegcp.Identity(), ...)`.

Passed, it is where the token comes from wherever the client finds GCP
with `SENSIVE_SERVICE_IDENTITY_SOURCE` unset
([how](../../client/README.md#your-services-identity)): Cloud Run, Cloud
Run jobs, App Engine and Compute Engine. The environment can also name it,
which makes a check fail, with the reason, when no token can be got:

```sh
SENSIVE_DAC_URL=https://dac.<deployment-domain>/api/dac
SENSIVE_SERVICE_IDENTITY_SOURCE=gcp   # optional where the client finds GCP itself
```

The token is for the service account the metadata server answers for. On
Kubernetes the client takes `gcp` only when it is named, since without
Workload Identity the metadata server answers for the node, whose identity
every pod on it shares. With Workload Identity, name `gcp`; without it,
mount a projected token at
`/var/run/secrets/sensive.ai/serviceaccount/token`, which the client finds
itself. Likewise, a Compute Engine instance's service account is every
workload's on the instance: register it only when the instance runs this
one service.

Google's Go library reaches the metadata server directly, never through a
proxy the environment names, so a service behind one needs nothing more.

## Register the service account

Add the service to the deployment's service accounts with:

- **Issuer**: `https://accounts.google.com`.
- **Subject**: the service account's unique ID, the `sub` Google puts in the
  token: `gcloud iam service-accounts describe <email> --format='value(uniqueId)'`.

The token's audience is the checker's origin: the scheme, host and port of
`SENSIVE_DAC_URL`.

## License

Apache-2.0: see [LICENSE](../../LICENSE).
