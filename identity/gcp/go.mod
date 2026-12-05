module github.com/sensive-ai/sensive-go/identity/gcp

go 1.26.0

// The client is the sibling module in this repository. Go ignores a replace
// directive outside the module being built, so a customer's build takes the
// client at the version required below.
replace github.com/sensive-ai/sensive-go/client => ../../client

require (
	cloud.google.com/go/compute/metadata v0.9.0
	github.com/sensive-ai/sensive-go/client v0.1.1
	google.golang.org/grpc v1.83.1
	google.golang.org/protobuf v1.36.11
)

require (
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
)
