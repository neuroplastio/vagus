FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg/endpoint/go.mod pkg/endpoint/go.sum ./pkg/endpoint/
COPY pkg/handoff/go.mod ./pkg/handoff/
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg/relay ./pkg/relay
COPY pkg/endpoint ./pkg/endpoint
COPY pkg/handoff ./pkg/handoff
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -o /out/web-derp ./cmd/web-derp

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/web-derp /web-derp
USER 65532:65532
EXPOSE 19452/udp 19451/udp 19453/tcp
ENTRYPOINT ["/web-derp"]
CMD ["relay", "-h"]
