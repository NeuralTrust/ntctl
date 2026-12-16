# The image the egress probe pod runs (`ntctl probe`). It holds the release's
# own Linux binaries, verified against the signed checksums.txt by the image
# job in .github/workflows/release.yml, which places them in dist/.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
COPY dist/linux_${TARGETARCH}/ntctl /ntctl
USER 65532:65532
ENTRYPOINT ["/ntctl"]
