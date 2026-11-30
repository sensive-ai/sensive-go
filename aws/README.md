# sensive-go/aws

The `aws` token source of the Sensive Go client, imported as `sensiveaws`.
With it, every access check a service sends carries a token AWS signs for
the service's own AWS identity, the role it runs as, and the service's
Sensive deployment admits it as one of its service accounts. No API key is
issued or stored.

The token comes from AWS STS
[`GetWebIdentityToken`](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetWebIdentityToken.html),
called with the process's own AWS credentials and region through the AWS
SDK for Go, and held in the AWS SDK's own bearer-token cache. The client
does everything else: the token's audience, and the checks that keep it
from going anywhere but the deployment's checker
([the client's README](../client/README.md#your-services-identity)).

## Use

Add the module and import it once, for its effect, where the service
starts:

```bash
go get github.com/sensive-ai/sensive-go/aws
```

```go
import _ "github.com/sensive-ai/sensive-go/aws" // the aws token source
```

Imported, it is the token source with `SENSIVE_SERVICE_IDENTITY_SOURCE`
unset wherever the client finds AWS: on Lambda, ECS, an EC2 instance, or
with an AWS web identity, and on Kubernetes only for a pod with an AWS
identity of its own (IRSA, EKS Pod Identity). A service that imports
`github.com/sensive-ai/sensive-go/gcp` too takes whichever platform it runs
on. The environment can also name it:

```sh
SENSIVE_DAC_URL=https://dac.<deployment-domain>/api/dac
SENSIVE_SERVICE_IDENTITY_SOURCE=aws   # optional where the client finds AWS itself
AWS_REGION=us-east-1                  # Lambda and ECS set it; STS is asked at the region's endpoint
```

Without this module imported, `SENSIVE_SERVICE_IDENTITY_SOURCE=aws` fails
`sensiveclient.FromEnv`, naming the module to add.

The AWS SDK finds the process's credentials and region itself: from the
environment on Lambda and ECS, and from the instance's metadata on EC2. It
asks the instance and container credential endpoints through a proxy the
environment names unless `NO_PROXY` names them, as it does for every AWS
SDK call in the process: list `169.254.169.254`, `169.254.170.2` and
`169.254.170.23` there.

## Set up AWS

1. **Turn on outbound web identity federation** in the account the service
   runs in, once: `aws iam enable-outbound-web-identity-federation`, or IAM,
   Account settings, in the console. It answers with the account's issuer
   URL, which `aws iam get-outbound-web-identity-federation-info` also gives.
2. **Let the service's role ask for a token for its checker only**:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": "sts:GetWebIdentityToken",
         "Resource": "*",
         "Condition": {
           "ForAllValues:StringEquals": {
             "sts:IdentityTokenAudience": "https://dac.<deployment-domain>"
           },
           "Null": { "sts:IdentityTokenAudience": "false" },
           "NumericLessThanEquals": { "sts:DurationSeconds": 300 }
         }
       }
     ]
   }
   ```

   The audience is the checker's origin: the scheme, host and port of
   `SENSIVE_DAC_URL`.

## Register the service account

Add the service to the deployment's service accounts with:

- **Issuer**: the account's issuer URL, from step 1.
- **Subject**: the `sub` STS puts in the token, the ARN of the IAM principal
  that asked for it (`arn:aws:iam::<account>:role/<name>` for a role), which
  `aws iam get-role --role-name <name> --query Role.Arn` prints. A token
  the service fetched is a credential for its checker, so it is not where
  to read the subject.

## What it asks STS for

Each token is signed with ES384 and lasts five minutes, the longest the
policy above allows. The next is fetched in the background once a check
finds the one held within 30 seconds of the expiry STS gave, and one fetch,
which may take ten seconds at most, serves every check waiting on it. The
process's AWS credentials are renewed five minutes before they expire, so
STS always has a session that outlives a token. When the role's AWS session
ends sooner than five minutes from now, STS refuses a five-minute token,
and the source asks for a one-minute token instead. A refusal is held for
a second: every check in that second fails with it, and none asks STS
again, since STS's requests count against a request quota the account's
other workloads share. An account with outbound federation off is named
as such.

## License

Apache-2.0: see [LICENSE](../LICENSE).
