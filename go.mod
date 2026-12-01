module neuroplast.io/web-derp

go 1.27.4

require (
	github.com/quic-go/quic-go v0.59.0
	golang.org/x/crypto v0.59.0
	neuroplast.io/web-derp/pkg/endpoint v0.0.0
	neuroplast.io/web-derp/pkg/handoff v0.0.0
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace neuroplast.io/web-derp/pkg/endpoint => ./pkg/endpoint

replace neuroplast.io/web-derp/pkg/handoff => ./pkg/handoff
