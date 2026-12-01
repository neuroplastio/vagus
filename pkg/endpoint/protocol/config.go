package protocol

import (
	"time"

	"github.com/quic-go/quic-go"
)

const RouteLifetime = 2 * time.Minute
const MaxRoutes = 1024

// MaxDetails bounds the details an endpoint publishes for browsers to fetch.
const MaxDetails = 4096

// Application error codes a relay closes an endpoint's link with.
const (
	// CodeRouteHeld: the relay already holds a link for this route ID.
	CodeRouteHeld quic.ApplicationErrorCode = 2
	// CodeFull: the relay holds as many endpoints as it serves.
	CodeFull quic.ApplicationErrorCode = 3
)

func Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams:         true,
		InitialPacketSize:       1452,
		DisablePathMTUDiscovery: true,
		KeepAlivePeriod:         10 * time.Second,
		// The packet stream, then one stream per published details.
		MaxIncomingStreams:    2,
		MaxIncomingUniStreams: -1,
	}
}
