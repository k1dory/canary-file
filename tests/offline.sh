#!/bin/sh
# CPU/memory-bounded, unprivileged Linux checks. No external network or host Go cache inside the container.
set -eu
cd "$(dirname "$0")/.."
mkdir -p bin
work=$(mktemp -d "$PWD/bin/vendor.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
vendor=$work/vendor
GOPROXY=off go mod vendor -o "$vendor"
docker run --rm --network=none --read-only --pids-limit=160 --cpus=2 --memory=2200m \
  --user=23000:23000 --security-opt=no-new-privileges --cap-drop=ALL \
  --ulimit cpu=240:260 --ulimit fsize=268435456:268435456 \
  --tmpfs /scratch:rw,exec,nosuid,nodev,size=1152m,mode=1777 \
  --mount "type=bind,src=$PWD/cmd,dst=/src/cmd,readonly" \
  --mount "type=bind,src=$PWD/internal,dst=/src/internal,readonly" \
  --mount "type=bind,src=$PWD/go.mod,dst=/src/go.mod,readonly" \
  --mount "type=bind,src=$PWD/go.sum,dst=/src/go.sum,readonly" \
  --mount "type=bind,src=$vendor,dst=/src/vendor,readonly" \
  --workdir /src golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f env -i HOME=/scratch TMPDIR=/scratch GOCACHE=/scratch/cache \
  GOPATH=/scratch/go PATH=/usr/local/go/bin:/usr/bin:/bin GOPROXY=off GOFLAGS=-mod=vendor \
  GOTOOLCHAIN=local GOMAXPROCS=2 timeout -k 5s 240s sh -ec '
   go version
   go test -race -count=1 -timeout=90s ./...
   go vet -race ./...
  '
