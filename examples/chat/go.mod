module neuroplast.io/vagus/examples/chat

go 1.26.0

require (
	github.com/quic-go/quic-go v0.59.0
	github.com/quic-go/webtransport-go v0.10.0
	neuroplast.io/vagus/pkg/connector v0.0.0-20261202122948-6a354a4473f3
	neuroplast.io/vagus/pkg/pin v0.0.0-20261202133324-36eb3b14b84d
)

require (
	github.com/dunglas/httpsfv v1.1.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	neuroplast.io/vagus/pkg/noise v0.0.0-20261202135405-a92d4fc19399 // indirect
	neuroplast.io/vagus/pkg/session v0.0.0-20261202135405-a92d4fc19399 // indirect
)

// The example builds against this checkout's connector.
replace neuroplast.io/vagus/pkg/connector => ../../pkg/connector

replace neuroplast.io/vagus/pkg/pin => ../../pkg/pin

replace neuroplast.io/vagus/pkg/session => ../../pkg/session

replace neuroplast.io/vagus/pkg/noise => ../../pkg/noise
