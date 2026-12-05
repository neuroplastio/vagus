package protocol

import (
	"crypto/tls"
	"time"

	"github.com/quic-go/quic-go"
)

// KeyExchange is the control link's only TLS key exchange.
const KeyExchange = tls.SecP384r1MLKEM1024

const (
	RouteLifetime = 2 * time.Minute
	MaxRoutes     = 1024
	MaxStatement  = 4096
	MaxSessions   = 256
	MaxOrigin     = 256
)

const (
	CodeFull     quic.ApplicationErrorCode = 3
	CodeReplaced quic.ApplicationErrorCode = 4
	// CodeProbe closes a round-trip probe once the challenge arrives.
	CodeProbe quic.ApplicationErrorCode = 5
)

const (
	CodeBadStatement quic.StreamErrorCode = 1
	CodeBadSession   quic.StreamErrorCode = 2
)

func Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams:         true,
		InitialPacketSize:       1452,
		DisablePathMTUDiscovery: true,
		KeepAlivePeriod:         10 * time.Second,
		MaxIncomingStreams:      2,
		MaxIncomingUniStreams:   -1,
	}
}

func SessionConfig() *quic.Config {
	c := Config()
	c.MaxIncomingStreams = MaxSessions
	return c
}
