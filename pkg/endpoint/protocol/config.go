package protocol

import (
	"time"

	"github.com/quic-go/quic-go"
)

const RouteLifetime = 2 * time.Minute
const MaxRoutes = 1024

func Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams:         true,
		InitialPacketSize:       1452,
		DisablePathMTUDiscovery: true,
		KeepAlivePeriod:         10 * time.Second,
		MaxIncomingStreams:      1,
		MaxIncomingUniStreams:   -1,
	}
}
