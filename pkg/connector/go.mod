module neuroplast.io/vagus/pkg/connector

go 1.26.0

require (
	github.com/quic-go/quic-go v0.59.0
	github.com/tinylib/msgp v1.6.5
	neuroplast.io/vagus/pkg/pin v0.0.0-20261203213813-88c5e0c66f71
	neuroplast.io/vagus/pkg/session v0.0.0-20261203213813-88c5e0c66f71
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	neuroplast.io/vagus/pkg/noise v0.0.0-20261203213813-88c5e0c66f71 // indirect
)

replace neuroplast.io/vagus/pkg/pin => ../pin

replace neuroplast.io/vagus/pkg/session => ../session

replace neuroplast.io/vagus/pkg/noise => ../noise
