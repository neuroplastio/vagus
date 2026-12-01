package endpoint_test

import (
	"crypto/ed25519"
	"net"
	"testing"

	"neuroplast.io/web-derp/pkg/endpoint"
)

// The hostname is part of the on-wire contract and survives software upgrades.
func TestRouteID(t *testing.T) {
	t.Parallel()
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range key {
		key[i] = byte(i)
	}
	const want = "mmg42klgyqzwneiskrelxms3j72bfje4omw3fsflyg4fqg6xcdoq"
	if got := endpoint.RouteID(key); got != want {
		t.Errorf("RouteID = %q, want %q", got, want)
	}
}

func TestForwardUDPRejectsInvalidBackends(t *testing.T) {
	t.Parallel()
	var ep endpoint.Endpoint
	resolvedEmpty, err := net.ResolveUDPAddr("udp", ":4443")
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []*net.UDPAddr{
		nil,
		resolvedEmpty,
		{IP: nil, Port: 4443},
		{IP: net.IPv4zero, Port: 4443},
		{IP: net.IPv6unspecified, Port: 4443},
		{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		{IP: net.IPv4(127, 0, 0, 1), Port: 70000},
	} {
		if err := ep.ForwardUDP(t.Context(), addr); err == nil {
			t.Fatalf("expected error for backend %v", addr)
		}
	}
}
