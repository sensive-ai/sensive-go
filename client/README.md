# sensive-go/client

The Go client of the Sensive Dynamic Access Checker, imported as `sensiveclient`.

Sensive uses your organization's access policies to decide whether a
person or AI agent inside your organization may perform an operation. This
client asks the checker for one decision at a time, over gRPC, and always
answers `ALLOW` or `DENY`.

## When to use it

Use the client directly when your service already has its own permission
layer, a central authorization service for example, and you want a Sensive
decision inside it. A gRPC service that wants its methods gated
declaratively uses `github.com/sensive-ai/sensive-go/grpc` instead, which is
built on this client and builds the requests for you.

## Configuration

The client reads its settings from the environment, and only from it:

| Variable | What it is | Default |
|---|---|---|
| `SENSIVE_DAC_URL` | The Dynamic Access Checker's URL | Required |
| `SENSIVE_ENVIRONMENT` | `PRODUCTION_DATA` or `TEST_DATA`: whether this deployment serves real data | `PRODUCTION_DATA` |
| `SENSIVE_TIMEOUT_MS` | How long one check may take, in milliseconds | `5000` |
| `SENSIVE_MODE` | `ENFORCED`, `LOG_ONLY` or `DISABLED` | `ENFORCED` |
| `SENSIVE_SERVICE_IDENTITY_SOURCE` | Where the service's identity comes from: `file:<path>`, `none`, or one of the platforms the service passes to `FromEnv`, such as `aws` | Detected ([below](#your-services-identity)) |

Values are trimmed, an empty value counts as unset, and a value from a
list is spelled exactly as shown. In `DISABLED` mode no other variable is
read.

```go
client, err := sensiveclient.FromEnv(sensiveaws.Identity())
if err != nil {
    log.Fatal(err) // a *sensiveclient.ConfigError naming the variable
}
defer client.Close()
```

`FromEnv` takes the service's identity first
([below](#your-services-identity)), and logs once what it read, and where
its token comes from, never a token. After the identity it takes gRPC dial
options for the connection only, such as a private certificate authority,
interceptors or keepalive; they never change where the client connects.
Build one client at startup and share it: it is safe for concurrent use.
`Close` waits for the `LOG_ONLY` checks still in flight and closes the
connection.

## Your service's identity

Every check carries a token your service's own platform signs for it, as
`authorization` metadata, so your Sensive deployment knows which service is
asking. Sensive issues nothing: there is no API key to store or rotate.

The identity `FromEnv` takes says which platforms the token may come from,
so a service that has not chosen does not build:

| Identity | Checks carry |
|---|---|
| `sensiveaws.Identity()` or `sensivegcp.Identity()` | A token that platform signs, where the service runs on it |
| `sensiveclient.Detect(sensiveaws.Identity(), sensivegcp.Identity())` | A token from whichever of them the service runs on, for a service built once and run on several |
| `sensiveclient.NoIdentity()` | Only a token a file holds, for a pod that mounts one or a service with no platform identity |

A platform's identity is a module of its own, so a service brings in the
SDK of each platform it passes and no other:
[`github.com/sensive-ai/sensive-go/identity/aws`](../identity/aws/README.md)
(`sensiveaws`) and
[`github.com/sensive-ai/sensive-go/identity/gcp`](../identity/gcp/README.md)
(`sensivegcp`).

With `SENSIVE_SERVICE_IDENTITY_SOURCE` unset, the client uses the first of
these that holds, reading only the environment and the host's files, never
the network:

1. **A token file at `/var/run/secrets/sensive.ai/serviceaccount/token`,**
   whatever identity the service passes. A Kubernetes pod mounts one as a
   projected service-account token, and SPIRE's spiffe-helper can write a
   JWT-SVID there.
2. **On Kubernetes without that file, the pod's own AWS identity** (IRSA or
   EKS Pod Identity) when the service passes `aws`; otherwise no token,
   since a platform's credentials in a pod may be its node's, which every
   pod on the node shares.
3. **Of the platforms the service passes, the one it runs on.** `aws` is
   recognised by the variables AWS sets for Lambda, ECS and a web identity,
   or an EC2 machine's firmware; `gcp` by the variables Google sets for
   Cloud Run, Cloud Run jobs and App Engine, or a Compute Engine machine's
   firmware. On none of them, no token; on more than one, no token either,
   and the client warns that you name it.

Set `SENSIVE_SERVICE_IDENTITY_SOURCE` only to choose otherwise:

| Value | The token |
|---|---|
| `file:<path>` | Read from that file, which your platform keeps fresh; read again at most once a second |
| A platform the service passes, such as `aws` or `gcp` | From that platform. Name `gcp` on GKE with Workload Identity, which is never chosen on its own |
| `none` | No token: checks carry no credential, which a deployment admits only while it accepts checks without one |

The variable chooses among the platforms in the code and never adds one:
naming a platform the service does not pass fails `FromEnv`, listing the
platforms it does.

The client holds a platform's token until 30 seconds before it expires,
by its `exp`, and fetches the next in the background while the held one
still serves. A platform is asked at most once a second: its refusal is
held for a second, and so is a token that arrives with less than 30
seconds left, or with no `exp`, so neither a fleet the platform refuses
nor a host whose clock runs ahead asks it again with every check.

Whatever its source, the token's audience is your checker's origin, the
scheme, host and port of `SENSIVE_DAC_URL`, and the client sends no token
minted for another: only a JWT of at most 16 KiB whose `aud` names the
origin. Any other, such as the Kubernetes API's token in a misnamed file,
fails the check unsent, and no error or log line quotes a token. A token
goes only over HTTPS, or over plain HTTP to a loopback address, which no
proxy the environment names carries; a source named for a plain HTTP
checker elsewhere fails `FromEnv`. Over HTTPS, a dial option that takes TLS
away fails the check rather than send the token in clear. A check carries
the service's token and no other: an `authorization` entry in the
context's outgoing metadata is not sent to the checker.

Getting a token counts toward the check's timeout: a check waits for it no
longer than its own timeout, whatever the source is doing, while one fetch
at a time runs on for the checks after it. A source the client detected
never fails a check, even where the service passes one platform: when it
cannot give a token, the check goes without one, and the client warns,
naming the source but not its error. A check waits for the token at most
half its timeout, the source is asked again in the background at most
once a second, and the client logs when checks carry a token again. A
source `SENSIVE_SERVICE_IDENTITY_SOURCE` names fails the check instead,
with the reason, which is how to find out why a token is missing.

Your deployment admits the service once you add it as a service account,
by the token's issuer and the service's exact subject. For AWS and GCP,
the [`aws`](../identity/aws/README.md#register-the-service-account) and
[`gcp`](../identity/gcp/README.md#register-the-service-account) modules'
READMEs say which; for the others:

| Source | Issuer | Subject |
|---|---|---|
| Kubernetes token file | The cluster's service-account issuer | `system:serviceaccount:<namespace>:<service account>` |
| SPIRE | The SPIRE server's JWT issuer | The SPIFFE ID |

A pod that mounts the token for the client to find:

```yaml
spec:
  containers:
    - name: app
      volumeMounts:
        - name: sensive-token
          mountPath: /var/run/secrets/sensive.ai/serviceaccount
          readOnly: true
  volumes:
    - name: sensive-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: https://dac.<deployment-domain>
              expirationSeconds: 3600
```

### A platform of your own

A platform the SDK has no module for is a `sensiveclient.Platform`: its
name, how to tell the service runs there, and how to fetch a token. The
client does the rest, holding, checking and refreshing the token as it
does any platform's.

```go
identity := sensiveclient.NewIdentity(sensiveclient.Platform{
    // How SENSIVE_SERVICE_IDENTITY_SOURCE and the log name it.
    Name: "acme-cloud",
    // Why the service runs there, or "", from the host's variables and
    // files alone. On Kubernetes, "" unless the pod has an identity of its
    // own, never the node's.
    Detect: func(h sensiveclient.Host) string {
        if h.Getenv("ACME_FUNCTION_NAME") != "" {
            return "ACME_FUNCTION_NAME is set"
        }
        return ""
    },
    // A JWT the platform signs for the service, for the audience.
    Fetch: func(ctx context.Context, audience string) (string, error) {
        return acmeIdentityToken(ctx, audience)
    },
})
```

## Checking access

```go
import (
    sensiveclient "github.com/sensive-ai/sensive-go/client"
    accessv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/access/v1"
    taxonomyv1 "github.com/sensive-ai/sensive-go/client/gen/sensive/taxonomy/v1"
    "google.golang.org/protobuf/proto"
)

result := client.CheckAccess(ctx, &accessv1.AccessCheckRequest{
    Principal:   &accessv1.Principal{Email: proto.String("jane@acme.com")},
    Application: proto.String("ledger"),
    Operation:   proto.String("customer.transactions.list"),
    Capability: &taxonomyv1.CapabilityDescriptors{
        Sources:       []taxonomyv1.Source_Value{taxonomyv1.Source_APPLICATION_USER},
        SemanticRoles: []taxonomyv1.SemanticRole_Value{taxonomyv1.SemanticRole_CORE_CONTENT},
        ActionTypes:   []taxonomyv1.ActionType_Value{taxonomyv1.ActionType_LIST},
    },
    Usage: &taxonomyv1.UsageDescriptors{
        Subjects:      []taxonomyv1.Subject_Value{taxonomyv1.Subject_USER},
        SourceDetails: []taxonomyv1.SourceDetail_Value{taxonomyv1.SourceDetail_USER},
    },
    Owner:        sensiveclient.OwnerID("cust_123"),
    ContextToken: proto.String(contextToken),
})

if !result.Allowed() {
    // Refuse, and return result.DecisionToken to the caller when it is
    // set, so they can justify their access and retry.
}
```

| Field | What it is |
|---|---|
| `Principal` | The employee or AI agent asking, by email |
| `Application` | The application's name in your policies and the access log |
| `Operation` | The operation's name in your policies and the access log |
| `Capability` | What the operation does with data, whoever calls it |
| `Categories` | The application's categories, from the taxonomy's category values; optional |
| `Usage` | How your organization uses the operation: whose data it is (`Subjects`, required) and, when the data comes from your application's users, which of their data (`SourceDetails`) |
| `Owner` | The customer whose data the request touches, when it names one: `sensiveclient.OwnerID(id)` or `sensiveclient.OwnerEmail(email)`, with both fields set when you know both |
| `ResourceId` | The specific resource the request touches, when it names one |
| `ContextToken` | The context token the caller sent, in the `sensive-context-token` header; unset when there is none |

Every taxonomy value is defined by its comment in
`proto/sensive/taxonomy/v1/taxonomy.proto`. In Go a value is named for its
type and itself: `APPLICATION_USER` is `taxonomyv1.Source_APPLICATION_USER`.
The client sets the environment from `SENSIVE_ENVIRONMENT`, and the mode,
on every check, whatever the request carries.

## Modes and results

`CheckAccess` always returns `ALLOW` or `DENY`, never an error:

| Case | The check | Result | Decision token |
|---|---|---|---|
| `ENFORCED`, the checker decides | Sent and waited on | The checker's `ALLOW` or `DENY` | Yes |
| `ENFORCED`, timed out or failed | Sent and waited on | `DENY` | No |
| `LOG_ONLY` | Sent in the background | `ALLOW`, at once | No |
| `DISABLED` | Not sent | `ALLOW`, at once | No |

In `LOG_ONLY` mode the caller never waits on Sensive: the connection and the
call happen after `CheckAccess` has returned, and the checker records the
decision it would have made, marked as not enforced. A check that fails
before the checker records it, such as one whose token cannot be got, is
logged, once until a check succeeds, so a rollout shows what `ENFORCED`
would deny. To introduce Sensive to a running service, start in `LOG_ONLY`
and switch to `ENFORCED` once the access log shows your policies deciding
as you intend.

Act on `result.Decision` alone. `result.Source` says where a result came
from (`SourceChecker`, `SourceTimeout`, `SourceFailure` or `SourceMode`),
and `result.Err` holds the failure behind a timeout or failure; both are
for logging.

When you cannot build a request at all, because the lookup of the owner
failed for example, `client.Failed(cause)` is the result to act on: `DENY`
in `ENFORCED` mode and `ALLOW` in the other two, the same as a check that
failed.

## Testing

Run tests with `SENSIVE_MODE=DISABLED` and every check is `ALLOW`, with no
checker. Code that takes a `sensiveclient.AccessChecker`, the two methods
`CheckAccess` and `Failed`, can be given a stand-in that returns the
`sensiveclient.Result` a test needs.

## What the module contains

`proto/` is the Dynamic Access Checker's API as a client sees it, with the
taxonomy it uses. `gen/` holds the Go
bindings, generated from `proto/`; `buf generate proto` with the module's
`buf.gen.yaml` reproduces it. The module depends on grpc-go and protobuf,
and `golang.org/x/sync` to share one fetch of a token among the checks
waiting on it, and nothing else; a platform's identity is in its own
module, under `identity/`. It reads a token's audience and expiry with the
standard library, and never its signature, which the checker verifies. Its
own tests, run with `go test ./...`, read the cases in `testdata/`.

## License

Apache-2.0: see [LICENSE](../LICENSE).
