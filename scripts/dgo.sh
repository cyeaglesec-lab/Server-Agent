#!/bin/sh
# Run the Go toolchain in a container (Go is not installed on the Mac).
# Usage: scripts/dgo.sh go test ./...
exec docker run --rm -v "$PWD":/src -w /src -v darkeagle-doctor-gocache:/go -e CGO_ENABLED=0 golang:1 "$@"
