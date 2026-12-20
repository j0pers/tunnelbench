# Release image, built by .github/workflows/release.yml after `make release`:
# the static Linux binary and nothing else but distroless's CA certificates
# (for https file URLs). Runs as the nonroot user.
FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
ARG VERSION
COPY dist/tunnelbench-${VERSION}-linux-${TARGETARCH} /tunnelbench
ENTRYPOINT ["/tunnelbench"]
