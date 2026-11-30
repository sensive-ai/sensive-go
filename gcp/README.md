# sensive-go/gcp

The `gcp` token source of the Sensive Go client, imported as `sensivegcp`.
With it, every access check a service sends carries an identity token
Google signs for the service account the service runs as, and the
service's Sensive deployment admits it as one of its service accounts. No
API key is issued or stored.

The token comes from the GCP metadata server, through Google's own Go
libraries (`cloud.google.com/go/compute/metadata` asks for it, and
`cloud.google.com/go/auth` holds it and fetches the next shortly before it
expires). Only the metadata server is asked, never a key file or a
person's own credentials, which Application Default Credentials would also
find. The client does everything else: the token's audience, and the checks
that keep it from going anywhere but the deployment's checker
([the client's README](../client/README.md#your-services-identity)).

## Use

Add the module and import it once, for its effect, where the service
starts:

```bash
go get github.com/sensive-ai/sensive-go/gcp
```

```go
import _ "github.com/sensive-ai/sensive-go/gcp" // the gcp token source
```

Imported, it is the token source with `SENSIVE_SERVICE_IDENTITY_SOURCE`
unset wherever the client finds GCP: on Cloud Run, a Cloud Run job, App
Engine or a Compute Engine instance. A service that imports
`github.com/sensive-ai/sensive-go/aws` too takes whichever platform it runs
on. The environment can also name it:

```sh
SENSIVE_DAC_URL=https://dac.<deployment-domain>/api/dac
SENSIVE_SERVICE_IDENTITY_SOURCE=gcp   # optional where the client finds GCP itself
```

Without this module imported, `SENSIVE_SERVICE_IDENTITY_SOURCE=gcp` fails
`sensiveclient.FromEnv`, naming the module to add.

The service runs where the metadata server answers for its own service
account: Cloud Run, App Engine, Compute Engine, or GKE with Workload
Identity. On Kubernetes the client never takes it unnamed, since on GKE
without Workload Identity the metadata server answers for the node, whose
identity every pod on it shares: with Workload Identity, name it
(`SENSIVE_SERVICE_IDENTITY_SOURCE=gcp`); without, mount a projected token
at `/var/run/secrets/sensive.ai/serviceaccount/token`, which the client
finds itself.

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

Apache-2.0: see [LICENSE](../LICENSE).
