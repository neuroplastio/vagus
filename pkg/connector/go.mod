module neuroplast.io/vagus/pkg/connector

go 1.26.0

require (
	github.com/quic-go/quic-go v0.59.0
	github.com/tinylib/msgp v1.6.5
	neuroplast.io/vagus/pkg/pin v0.0.0-20261202115416-f9b00eb539b8
	neuroplast.io/vagus/pkg/session v0.0.0-20261202122948-6a354a4473f3
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	neuroplast.io/vagus/pkg/noise v0.0.0-20261202122948-6a354a4473f3 // indirect
)

replace neuroplast.io/vagus/pkg/pin => ../pin

replace neuroplast.io/vagus/pkg/session => ../session

replace neuroplast.io/vagus/pkg/noise => ../noise
