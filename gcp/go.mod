module github.com/sensive-ai/sensive-go/gcp

go 1.26.0

// The client is the sibling module in this repository. Go ignores a replace
// directive outside the module being built, so a customer's build takes the
// client at the version required below.
replace github.com/sensive-ai/sensive-go/client => ../client

require (
	cloud.google.com/go/auth v0.17.0
	cloud.google.com/go/compute/metadata v0.9.0
	github.com/golang-jwt/jwt/v5 v5.2.2
	github.com/sensive-ai/sensive-go/client v0.1.1
	google.golang.org/grpc v1.77.0
	google.golang.org/protobuf v1.36.11
)

require (
	github.com/googleapis/gax-go/v2 v2.15.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20251202230838-ff82c1b0f217 // indirect
)
