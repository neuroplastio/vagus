module neuroplast.io/vagus

go 1.27.4

require (
	github.com/coder/websocket v1.8.15
	github.com/quic-go/quic-go v0.59.0
	golang.org/x/crypto v0.59.0
	neuroplast.io/vagus/pkg/connector v0.0.0-20261202122948-6a354a4473f3
	neuroplast.io/vagus/pkg/handoff v0.0.0-20261202092555-0d0be2a1c384
	neuroplast.io/vagus/pkg/pin v0.0.0-20261202130923-1fbd760df24a
	neuroplast.io/vagus/pkg/session v0.0.0-20261202122948-6a354a4473f3
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	neuroplast.io/vagus/pkg/noise v0.0.0-20261202122948-6a354a4473f3 // indirect
)

replace neuroplast.io/vagus/pkg/connector => ./pkg/connector

replace neuroplast.io/vagus/pkg/handoff => ./pkg/handoff

replace neuroplast.io/vagus/pkg/pin => ./pkg/pin

replace neuroplast.io/vagus/pkg/session => ./pkg/session

replace neuroplast.io/vagus/pkg/noise => ./pkg/noise
