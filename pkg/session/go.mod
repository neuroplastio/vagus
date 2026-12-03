module neuroplast.io/vagus/pkg/session

go 1.26.0

require (
	github.com/tinylib/msgp v1.6.5
	neuroplast.io/vagus/pkg/noise v0.0.0-20261203221226-a3861405f1a2
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace neuroplast.io/vagus/pkg/noise => ../noise
