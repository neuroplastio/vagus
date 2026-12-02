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

// CodeBadSession is the stream error a connector refuses a session stream
// with: an unreadable header, or no room.
const CodeBadSession quic.StreamErrorCode = 2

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

// MaxSessions bounds the browser sessions a relay carries to one connector at
// once: the streams the connector lets it open.
const MaxSessions = 256

// MaxOrigin bounds the Origin a session stream reports.
const MaxOrigin = 256

// SessionConfig is Config for a connector that accepts sessions.
func SessionConfig() *quic.Config {
	c := Config()
	c.MaxIncomingStreams = MaxSessions
	return c
}
