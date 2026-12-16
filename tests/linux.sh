#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p bin
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in
  aarch64|arm64) arch=arm64 ;;
  x86_64|amd64) arch=amd64 ;;
  *) echo "Unsupported test platform: $arch" >&2; exit 1 ;;
esac
GOARCH="$arch" GOOS=linux CGO_ENABLED=0 go test -c -o bin/sensor.test ./internal/sensor
# No host PID namespace, host data, host network, Docker socket or --privileged.
docker run --rm --network=none --read-only --pids-limit=128 --memory=256m --cpus=2 --ulimit cpu=60:65 --ulimit fsize=16777216:16777216 \
  --security-opt=no-new-privileges --cap-drop=ALL --cap-add=SYS_ADMIN \
  --cap-add=KILL --cap-add=SETUID --cap-add=SETGID --cap-add=CHOWN --cap-add=DAC_OVERRIDE \
  --tmpfs /scratch:rw,noexec,nosuid,size=32m \
  --mount "type=bind,src=$PWD/bin/sensor.test,dst=/sensor.test,readonly" \
  alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc env -i HOME=/scratch TMPDIR=/scratch CANARY_INTEGRATION=1 /sensor.test -test.v -test.timeout=90s
