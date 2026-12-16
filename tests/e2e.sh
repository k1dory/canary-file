#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p bin
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in
  aarch64|arm64) arch=arm64 ;;
  x86_64|amd64) arch=amd64 ;;
  *) exit 1 ;;
esac
if [ -z "${TEST_BINARY:-}" ]; then
  GOARCH="$arch" GOOS=linux CGO_ENABLED=0 go build -o bin/canary-e2e ./cmd/canary
  TEST_BINARY="$PWD/bin/canary-e2e"
fi
set --
if [ -n "${PG_FIXTURE:-}" ]; then
  set -- --mount "type=bind,src=$PG_FIXTURE,dst=/pg-test-client,readonly"
fi
docker run --rm --network=none --read-only --pids-limit=128 --cpus=2 --memory=384m \
  --ulimit cpu=60:65 --ulimit fsize=16777216:16777216 \
  --security-opt=no-new-privileges --cap-drop=ALL --cap-add=SYS_ADMIN \
  --cap-add=KILL --cap-add=SETUID --cap-add=SETGID --cap-add=CHOWN --cap-add=DAC_OVERRIDE \
  --tmpfs /scratch:rw,noexec,nosuid,nodev,size=48m,mode=1777 \
  --mount "type=bind,src=$TEST_BINARY,dst=/canary,readonly" \
  --mount "type=bind,src=$PWD/tests/e2e.py,dst=/e2e.py,readonly" \
  "$@" golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f env -i HOME=/scratch TMPDIR=/scratch PATH=/usr/bin:/bin \
  CANARY_DISPOSABLE=1 timeout -k 2s 60s python3 -IB /e2e.py
