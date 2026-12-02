package protocol

import (
	"time"

	"github.com/quic-go/quic-go"
)

const RouteLifetime = 2 * time.Minute
const MaxRoutes = 1024

// MaxStatement bounds the statement a connector publishes for clients to
// fetch: pin.MaxStatement.
const MaxStatement = 4096

// Application error codes a relay closes a connector's link with.
const (
	// Code 2 is retired: it refused a second link for a held route.

	// CodeFull: the relay holds as many connectors as it serves.
	CodeFull quic.ApplicationErrorCode = 3
	// CodeReplaced: a newer link proved the same route's key, and the relay
	// moved the route to it.
	CodeReplaced quic.ApplicationErrorCode = 4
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
