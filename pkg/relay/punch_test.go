package relay_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
)

const nodeALPN = "test-node"

type site struct {
	control string
	tls     *tls.Config
}

// startSite runs a relay and returns how a connector reaches its control
// endpoint.
func startSite(ctx context.Context, t *testing.T) site {
	t.Helper()
	public, control := socket(t), socket(t)
	cert, roots := certificate(t, "control.test")
	go func() { _ = relay.Serve(ctx, public, control, "relay.test", cert, relay.Options{}) }()
	return site{control: control.LocalAddr().String(), tls: &tls.Config{ServerName: "control.test", RootCAs: roots}}
}

// listenNode serves echo streams on tr's socket, as a node does beside its
// connector.
func listenNode(ctx context.Context, t *testing.T, tr *quic.Transport) *x509.CertPool {
	t.Helper()
	cert, roots := certificate(t, "node.test")
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{nodeALPN}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				s, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				b, _ := io.ReadAll(s)
				_, _ = s.Write(append([]byte("echo "), b...))
				_ = s.Close()
			}()
		}
	}()
	return roots
}

func transport(t *testing.T, conn net.PacketConn) *quic.Transport {
	t.Helper()
	tr := &quic.Transport{Conn: conn}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func dialNode(ctx context.Context, tr *quic.Transport, to netip.AddrPort, roots *x509.CertPool, wait time.Duration) error {
	d, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	c, err := tr.Dial(d, net.UDPAddrFromAddrPort(to), &tls.Config{ServerName: "node.test", RootCAs: roots, NextProtos: []string{nodeALPN}}, &quic.Config{DisablePathMTUDiscovery: true})
	if err != nil {
		return err
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	s, err := c.OpenStreamSync(d)
	if err != nil {
		return err
	}
	if _, err := s.Write([]byte("direct")); err != nil {
		return err
	}
	_ = s.Close()
	b, err := io.ReadAll(s)
	if err != nil {
		return err
	}
	if string(b) != "echo direct" {
		return errors.New("wrong echo: " + string(b))
	}
	return nil
}

// Two nodes behind cone NATs: each learns its public address from a relay
// on the socket it listens and dials on, two sites agree on it, and a
// punch from the listener lets the other's dial through. Without the
// punch, the listener's NAT drops the dial.
func TestPunchThroughConeNATs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	one, two := startSite(ctx, t), startSite(ctx, t)
	trA, trB := transport(t, newNAT(t, coneNAT)), transport(t, newNAT(t, coneNAT))
	roots := listenNode(ctx, t, trB)

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := connector.Dial(ctx, one.control, one.tls, key, connector.ModeStream, connector.WithTransport(trB))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	addrB := b.Address()
	if !addrB.IsValid() {
		t.Fatal("the relay told the connector no address")
	}
	if again, err := connector.Observe(ctx, two.control, two.tls, trB); err != nil || again != addrB {
		t.Fatalf("site two sees %v (%v), site one %v", again, err, addrB)
	}
	addrA, err := connector.Observe(ctx, one.control, one.tls, trA)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := connector.Observe(ctx, two.control, two.tls, trA); err != nil || again != addrA {
		t.Fatalf("site two sees %v (%v), site one %v", again, err, addrA)
	}

	if err := dialNode(ctx, trA, addrB, roots, time.Second); err == nil {
		t.Fatal("dialed through the NAT without a punch: the NAT filters nothing")
	}
	punched := make(chan error, 1)
	go func() { punched <- connector.Punch(ctx, trB, addrA) }()
	if err := dialNode(ctx, trA, addrB, roots, 5*time.Second); err != nil {
		t.Fatalf("after the punch: %v", err)
	}
	if err := <-punched; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// A symmetric NAT shows each site another address, which is how a node
// tells it can't be punched to; a punch toward the address one site saw
// opens nothing for the port the dial comes from.
func TestSymmetricNATIsTold(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	one, two := startSite(ctx, t), startSite(ctx, t)
	trA, trB := transport(t, newNAT(t, symmetricNAT)), transport(t, newNAT(t, coneNAT))
	roots := listenNode(ctx, t, trB)
	addrA, err := connector.Observe(ctx, one.control, one.tls, trA)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := connector.Observe(ctx, two.control, two.tls, trA); err != nil || again == addrA || again.Addr() != addrA.Addr() {
		t.Fatalf("site one sees %v, site two %v (%v)", addrA, again, err)
	}
	addrB, err := connector.Observe(ctx, one.control, one.tls, trB)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = connector.Punch(ctx, trB, addrA) }()
	if err := dialNode(ctx, trA, addrB, roots, 2*time.Second); err == nil {
		t.Fatal("a symmetric NAT was punched through")
	}
}

// A connector that asked hears its new address when its NAT rebinds.
func TestObservedAddressFollowsARebind(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	one := startSite(ctx, t)
	n := newNAT(t, coneNAT)
	tr := transport(t, n)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := connector.Dial(ctx, one.control, one.tls, key, connector.ModeStream, connector.WithTransport(tr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	before := c.Address()
	n.rebind()
	select {
	case after := <-c.Addresses():
		if after == before || !after.IsValid() || c.Address() != after {
			t.Fatalf("before %v, after %v, Address %v", before, after, c.Address())
		}
	case <-ctx.Done():
		t.Fatal("no address after the rebind")
	}
}

// Without WithTransport, a connector neither asks nor hears.
func TestNoAddressUnasked(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	one := startSite(ctx, t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := connector.Dial(ctx, one.control, one.tls, key, connector.ModeStream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if c.Address().IsValid() || c.Addresses() != nil {
		t.Fatalf("an unasked address: %v", c.Address())
	}
}
