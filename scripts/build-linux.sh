#!/bin/sh
# Build the two release binaries with the same Go toolchain in isolated
# Linux containers, using only dependencies already present in the Go cache.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -eq 0 ]; then
  exec python3 scripts/package.py --docker
fi
# The publisher calls this copy inside its private snapshot.
if [ "$#" -ne 2 ] || [ "$1" != "--snapshot" ] || [ ! -f SOURCE_MANIFEST.json ]; then
  echo "Run ./scripts/build-linux.sh without arguments" >&2
  exit 1
fi
out=$2
ldflags=${CANARY_LDFLAGS:-"-s -w"}
work=$(mktemp -d "$PWD/.vendor.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
vendor=$work/vendor
GOPROXY=off go mod vendor -o "$vendor"
for arch in arm64 amd64; do
  echo "Building linux/$arch"
  docker run --rm --network=none --read-only --pids-limit=128 --cpus=2 --memory=2200m \
    --user=23000:23000 --security-opt=no-new-privileges --cap-drop=ALL \
    --ulimit cpu=200:210 --ulimit fsize=268435456:268435456 \
    --tmpfs /scratch:rw,exec,nosuid,nodev,size=1152m,mode=1777 \
    --mount "type=bind,src=$PWD/cmd,dst=/src/cmd,readonly" \
    --mount "type=bind,src=$PWD/internal,dst=/src/internal,readonly" \
    --mount "type=bind,src=$PWD/go.mod,dst=/src/go.mod,readonly" \
    --mount "type=bind,src=$PWD/go.sum,dst=/src/go.sum,readonly" \
    --mount "type=bind,src=$vendor,dst=/src/vendor,readonly" \
    --workdir /src golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f env -i HOME=/scratch TMPDIR=/scratch GOCACHE=/scratch/cache \
    GOPATH=/scratch/go PATH=/usr/local/go/bin:/usr/bin:/bin GOPROXY=off GOFLAGS=-mod=vendor \
    GOTOOLCHAIN=local GOMAXPROCS=2 CGO_ENABLED=0 GOARCH="$arch" LDFLAGS="$ldflags" timeout -k 5s 200s sh -ec '
      go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o /scratch/canary ./cmd/canary
      cat /scratch/canary
    ' > "$out/canary-linux-$arch"
  chmod 0755 "$out/canary-linux-$arch"
done
