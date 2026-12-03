package protocol

import (
	"time"

	"github.com/quic-go/quic-go"
)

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
