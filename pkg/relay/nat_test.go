package relay_test

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

type natKind int

const (
	// coneNAT maps an inside socket to one public port for every
	// destination: a port-restricted cone.
	coneNAT natKind = iota
	// symmetricNAT maps it to a new public port for each destination.
	symmetricNAT
)

type datagram struct {
	b    []byte
	from netip.AddrPort
}

type natPort struct {
	sock    *net.UDPConn
	allowed map[netip.AddrPort]bool
}

// nat is a userspace NAT in front of one inside socket, which it is: a
// net.PacketConn for a quic.Transport. A public port takes a datagram only
// from an address it has sent to.
type nat struct {
	t    *testing.T
	kind natKind
	in   chan datagram
	done chan struct{}

	mu       sync.Mutex
	ports    map[netip.AddrPort]*natPort
	deadline time.Time
	wake     chan struct{}
	once     sync.Once
}

func newNAT(t *testing.T, kind natKind) *nat {
	t.Helper()
	n := &nat{t: t, kind: kind, in: make(chan datagram, 256), done: make(chan struct{}), ports: make(map[netip.AddrPort]*natPort), wake: make(chan struct{})}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func (n *nat) port(to netip.AddrPort) (*natPort, error) {
	key := to
	if n.kind == coneNAT {
		key = netip.AddrPort{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if p := n.ports[key]; p != nil {
		p.allowed[to] = true
		return p, nil
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	p := &natPort{sock: sock, allowed: map[netip.AddrPort]bool{to: true}}
	n.ports[key] = p
	go n.receive(p)
	return p, nil
}

func (n *nat) receive(p *natPort) {
	b := make([]byte, 65535)
	for {
		size, from, err := p.sock.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		n.mu.Lock()
		ok := p.allowed[from]
		n.mu.Unlock()
		if !ok {
			continue
		}
		select {
		case n.in <- datagram{b: append([]byte(nil), b[:size]...), from: from}:
		case <-n.done:
			return
		}
	}
}

// rebind moves a cone NAT's mapping to a new public port, as a NAT does
// when its mapping times out or the network under it changes.
func (n *nat) rebind() {
	n.mu.Lock()
	old := n.ports[netip.AddrPort{}]
	delete(n.ports, netip.AddrPort{})
	n.mu.Unlock()
	if old != nil {
		_ = old.sock.Close()
	}
}

func (n *nat) WriteTo(b []byte, addr net.Addr) (int, error) {
	a, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, net.InvalidAddrError("not a UDP address")
	}
	to := a.AddrPort()
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	p, err := n.port(to)
	if err != nil {
		return 0, err
	}
	return p.sock.WriteToUDPAddrPort(b, to)
}

func (n *nat) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n.mu.Lock()
		deadline, wake := n.deadline, n.wake
		n.mu.Unlock()
		if size, from, ok, err := n.read(b, deadline, wake); ok {
			return size, from, err
		}
	}
}

// read waits for a datagram until the deadline, or until the deadline
// changes, when it returns false.
func (n *nat) read(b []byte, deadline time.Time, wake <-chan struct{}) (int, net.Addr, bool, error) {
	var expired <-chan time.Time
	if !deadline.IsZero() {
		wait := time.Until(deadline)
		if wait <= 0 {
			return 0, nil, true, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case d := <-n.in:
		return copy(b, d.b), net.UDPAddrFromAddrPort(d.from), true, nil
	case <-n.done:
		return 0, nil, true, net.ErrClosed
	case <-expired:
		return 0, nil, true, os.ErrDeadlineExceeded
	case <-wake:
		return 0, nil, false, nil
	}
}

func (n *nat) Close() error {
	n.once.Do(func() {
		close(n.done)
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, p := range n.ports {
			_ = p.sock.Close()
		}
	})
	return nil
}

func (*nat) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 4000} }

func (n *nat) SetDeadline(t time.Time) error { return n.SetReadDeadline(t) }

func (n *nat) SetReadDeadline(t time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.deadline = t
	close(n.wake)
	n.wake = make(chan struct{})
	return nil
}

func (*nat) SetWriteDeadline(time.Time) error { return nil }
