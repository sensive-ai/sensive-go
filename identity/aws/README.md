# sensive-go/identity/aws

The `aws` identity of the Sensive Go client, imported as `sensiveaws`. With
it, every access check a service sends carries a token AWS signs for the
service's own AWS identity, the role it runs as, and the service's Sensive
deployment admits it as one of its service accounts. No API key is issued
or stored.

The token comes from AWS STS
[`GetWebIdentityToken`](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetWebIdentityToken.html),
called with the process's own AWS credentials and region through the AWS
SDK for Go. This module only says how to tell a service runs on AWS and
how to fetch a token; the client does everything else: holding the token
and fetching the next before it expires, its audience, and the checks that
keep it from going anywhere but the deployment's checker
([the client's README](../../client/README.md#your-services-identity)).

## Use

Add the module, and pass its identity to the client:

```bash
go get github.com/sensive-ai/sensive-go/identity/aws
```

```go
import (
    sensiveclient "github.com/sensive-ai/sensive-go/client"
    sensiveaws "github.com/sensive-ai/sensive-go/identity/aws"
)

client, err := sensiveclient.FromEnv(sensiveaws.Identity())
```

`sensivegrpc.FromEnv` takes it the same way, as its first argument. A
service that runs on AWS and elsewhere passes it among the others, in
`sensiveclient.Detect(sensiveaws.Identity(), ...)`.

Passed, it is where the token comes from wherever the client finds AWS
with `SENSIVE_SERVICE_IDENTITY_SOURCE` unset
([how](../../client/README.md#your-services-identity)): Lambda, ECS, EC2,
or a Kubernetes pod with an AWS identity of its own (IRSA or EKS Pod
Identity). The environment can also name it, which makes a check fail,
with the reason, when no token can be got:

```sh
SENSIVE_DAC_URL=https://dac.<deployment-domain>/api/dac
SENSIVE_SERVICE_IDENTITY_SOURCE=aws   # optional where the client finds AWS itself
AWS_REGION=us-east-1                  # Lambda and ECS set it; STS is asked at the region's endpoint
```

The AWS SDK finds the process's credentials and region itself: from the
environment on Lambda and ECS, and from the instance's metadata on EC2. It
asks the instance and container credential endpoints through a proxy the
environment names unless `NO_PROXY` names them, as it does for every AWS
SDK call in the process: list `169.254.169.254`, `169.254.170.2` and
`169.254.170.23` there.

The token is for whatever AWS identity the process has. On EC2 with no
role of the service's own, such as an ECS task with no task role, that is
the instance's role, which every workload on the instance shares: give the
service a role of its own before you register it.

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

- Each token is signed with ES384 and lasts five minutes, the longest the
  policy above allows; the client fetches the next within 30 seconds of its
  expiry.
- When the role's AWS session ends sooner than five minutes from now, it
  asks for a one-minute token instead, and the process's AWS credentials
  are renewed five minutes before they expire, so a rotation never leaves a
  session too short for a token.
- An account with outbound federation off is named as such in the error.
  The client holds a refusal for a second, so a role STS refuses does not
  spend the request quota the account's other workloads share.

## License

Apache-2.0: see [LICENSE](../../LICENSE).
