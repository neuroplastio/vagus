package protocol

import (
	"time"

	"github.com/quic-go/quic-go"
)

const RouteLifetime = 2 * time.Minute
const MaxRoutes = 1024

// MaxStatement bounds the statement an endpoint publishes for clients to
// fetch: pin.MaxStatement.
const MaxStatement = 4096

// Application error codes a relay closes an endpoint's link with.
const (
	// CodeRouteHeld: the relay already holds a link for this route ID.
	CodeRouteHeld quic.ApplicationErrorCode = 2
	// CodeFull: the relay holds as many endpoints as it serves.
	CodeFull quic.ApplicationErrorCode = 3
)

// CodeBadStatement is the stream error a relay refuses a published statement
// with: one its route's key didn't sign.
const CodeBadStatement quic.StreamErrorCode = 1

func Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams:         true,
		InitialPacketSize:       1452,
		DisablePathMTUDiscovery: true,
		KeepAlivePeriod:         10 * time.Second,
		// The packet stream, then one stream per published statement.
		MaxIncomingStreams:    2,
		MaxIncomingUniStreams: -1,
	}
}
