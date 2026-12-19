# The image carries the exact ELF from the release archive, it does not rebuild it.
# Build context: the dist directory after `make release` (canary-linux-amd64/arm64).
#   docker buildx build --platform linux/amd64,linux/arm64 -f Dockerfile "$(readlink -f dist)"
# The default user is nonroot (65532) for `serve` and `relay`. `watch` and `plant`
# need root with CAP_SYS_ADMIN/CAP_KILL, see deploy/compose.yaml.example.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
COPY --chmod=0755 canary-linux-${TARGETARCH} /usr/local/bin/canary
ENTRYPOINT ["/usr/local/bin/canary"]
CMD ["help"]
