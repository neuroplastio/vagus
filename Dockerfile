FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg/connector/go.mod pkg/connector/go.sum ./pkg/connector/
COPY pkg/handoff/go.mod ./pkg/handoff/
COPY pkg/pin/go.mod pkg/pin/go.sum ./pkg/pin/
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg/relay ./pkg/relay
COPY pkg/connector ./pkg/connector
COPY pkg/handoff ./pkg/handoff
COPY pkg/pin ./pkg/pin
ARG TARGETOS
ARG TARGETARCH
# Stamped by release.yml for `vagus version`; the image has no .git to read.
ARG VERSION
ARG COMMIT
ARG CHANNEL
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath \
    -ldflags="-X main.version=$VERSION -X main.commit=$COMMIT -X main.channel=$CHANNEL" -o /out/vagus ./cmd/vagus
# The connector's -leaf-dir: a volume mounted here starts owned by the
# image's user.
RUN mkdir /out/leaves

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vagus /vagus
COPY --from=build --chown=65532:65532 /out/leaves /leaves
USER 65532:65532
EXPOSE 19452/udp 19451/udp 19453/tcp
ENTRYPOINT ["/vagus"]
CMD ["relay", "-h"]
