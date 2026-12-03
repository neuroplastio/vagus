package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
	"neuroplast.io/vagus/pkg/session"
)

type endpoint struct {
	c          *connector.Conn
	route      string
	noise      *ecdh.PublicKey
	handshakes chan struct{}
}

const connectorHandshakes = 16

type rig struct {
	ctx       context.Context
	cfg       *config
	client    *http.Client
	endpoints []*endpoint
	sink      *sink
	next      atomic.Uint64
}

func newRig(ctx context.Context, cfg *config) (*rig, error) {
	roots := (*x509.CertPool)(nil)
	if cfg.ca != "" {
		pem, err := os.ReadFile(cfg.ca)
		if err != nil {
			return nil, err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("-ca: no certificate in " + cfg.ca)
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig:     &tls.Config{ServerName: cfg.host, RootCAs: roots},
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4 * cfg.parallel,
		MaxIdleConnsPerHost: 4 * cfg.parallel,
		IdleConnTimeout:     30 * time.Second,
	}
	r := &rig{ctx: ctx, cfg: cfg, client: &http.Client{Transport: transport, Timeout: 15 * time.Second}}
	if cfg.test == "quic" {
		var err error
		if r.sink, err = newSink(ctx, cfg.echo); err != nil {
			return nil, err
		}
	}
	controlHost, _, err := net.SplitHostPort(cfg.control)
	if err != nil {
		return nil, fmt.Errorf("-control: %w", err)
	}
	r.endpoints = make([]*endpoint, cfg.routes)
	errs := make([]error, cfg.routes)
	var wg sync.WaitGroup
	gate := make(chan struct{}, 16)
	for i := range cfg.routes {
		wg.Go(func() {
			gate <- struct{}{}
			defer func() { <-gate }()
			r.endpoints[i], errs[i] = r.attach(ctx, &tls.Config{ServerName: controlHost, RootCAs: roots})
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		r.close()
		return nil, fmt.Errorf("attach connectors: %w", err)
	}
	return r, nil
}

func (r *rig) attach(ctx context.Context, config *tls.Config) (*endpoint, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	noise, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dial, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, err := connector.Dial(dial, r.cfg.control, config, key, r.cfg.mode, connector.WithSessions())
	if err != nil {
		return nil, err
	}
	c.SetNoiseKeys([]*ecdh.PrivateKey{noise})
	go echoSessions(ctx, c)
	if r.sink != nil {
		go func() { _ = c.ForwardUDP(ctx, r.sink.addr) }()
	}
	return &endpoint{c: c, route: connector.RouteID(pub), noise: noise.PublicKey(), handshakes: make(chan struct{}, connectorHandshakes)}, nil
}

func echoSessions(ctx context.Context, c *connector.Conn) {
	for {
		s, err := c.AcceptSession(ctx)
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = s.Close() }()
			for {
				st, err := s.AcceptStream(ctx)
				if err != nil {
					return
				}
				go func() {
					buf := make([]byte, 32<<10)
					_, _ = io.CopyBuffer(st, st, buf)
					_ = st.CloseWrite()
				}()
			}
		}()
	}
}

func (r *rig) close() {
	for _, e := range r.endpoints {
		if e != nil {
			_ = e.c.Close()
		}
	}
	if r.sink != nil {
		_ = r.sink.conn.Close()
	}
	r.client.CloseIdleConnections()
}

func (r *rig) pick() *endpoint {
	return r.endpoints[int(r.next.Add(1)%uint64(len(r.endpoints)))]
}

func (r *rig) ticket(ctx context.Context, e *endpoint) (label, why string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+r.cfg.relay+"/v1/routes/"+e.route, http.NoBody)
	if err != nil {
		return "", "ticket", err
	}
	req.Header.Set("Origin", r.cfg.origin)
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	res, err := r.client.Do(req)
	if err != nil {
		return "", "ticket: " + kind(err), err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return "", "ticket: " + kind(err), err
	}
	if res.StatusCode != http.StatusCreated || len(b) != 32 {
		why := fmt.Sprintf("ticket %d", res.StatusCode)
		if res.StatusCode == http.StatusForbidden {
			why += " (is -origin one of the relay's -allow-origins, with no Turnstile?)"
		}
		return "", why, errors.New(why)
	}
	return string(b), "", nil
}

func (r *rig) open(ctx context.Context, e *endpoint) (s *session.Session, took time.Duration, why string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	select {
	case e.handshakes <- struct{}{}:
		defer func() { <-e.handshakes }()
	case <-ctx.Done():
		return nil, 0, "waiting for this connector", ctx.Err()
	}
	start := time.Now()
	s, why, err = r.handshake(ctx, e)
	return s, time.Since(start), why, err
}

func (r *rig) handshake(ctx context.Context, e *endpoint) (*session.Session, string, error) {
	label, why, err := r.ticket(ctx, e)
	if err != nil {
		return nil, why, err
	}
	ws, res, err := websocket.Dial(ctx, "wss://"+r.cfg.relay+relay.SessionPath+label, &websocket.DialOptions{
		HTTPClient: r.client,
		HTTPHeader: http.Header{"Origin": {r.cfg.origin}},
	})
	if res != nil && res.Body != nil {
		_ = res.Body.Close()
	}
	if err != nil {
		if res != nil && res.StatusCode != http.StatusSwitchingProtocols {
			return nil, fmt.Sprintf("websocket %d", res.StatusCode), err
		}
		return nil, "websocket: " + kind(err), err
	}
	ws.SetReadLimit(128 << 10)
	s, err := session.Dial(ctx, websocket.NetConn(r.ctx, ws, websocket.MessageBinary), e.route, e.noise, "/stress")
	if err != nil {
		_ = ws.CloseNow()
		return nil, "noise: " + kind(err), err
	}
	return s, "", nil
}

func (r *rig) openMany(ctx context.Context, n int, took *latencies, failed *reasons) []*session.Session {
	var mu sync.Mutex
	var opened []*session.Session
	var wg sync.WaitGroup
	gate := make(chan struct{}, r.cfg.parallel)
	for range n {
		select {
		case gate <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return opened
		}
		wg.Go(func() {
			defer func() { <-gate }()
			s, d, why, err := r.open(ctx, r.pick())
			if err != nil {
				if ctx.Err() == nil {
					failed.add(why)
				}
				return
			}
			took.add(d)
			mu.Lock()
			opened = append(opened, s)
			mu.Unlock()
		})
	}
	wg.Wait()
	return opened
}

func kind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE):
		return "out of files here"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "out of ports here"
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return "timeout"
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "certificate"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func (r *rig) probe(ctx context.Context, rtt *latencies, failed *reasons) {
	out := make([]byte, 1024)
	in := make([]byte, 1024)
	for ctx.Err() == nil {
		s, _, why, err := r.open(ctx, r.endpoints[0])
		if err != nil {
			if ctx.Err() == nil {
				failed.add("probe " + why)
			}
			_ = sleep(ctx, time.Second)
			continue
		}
		st, err := s.OpenStream(ctx)
		for err == nil {
			if err = sleep(ctx, 100*time.Millisecond); err != nil {
				break
			}
			start := time.Now()
			if _, err = st.Write(out); err != nil {
				break
			}
			if _, err = io.ReadFull(st, in); err != nil {
				break
			}
			rtt.add(time.Since(start))
		}
		if ctx.Err() == nil {
			failed.add("probe: " + kind(err))
		}
		_ = s.Close()
	}
}

type sink struct {
	conn         *net.UDPConn
	addr         *net.UDPAddr
	echo         bool
	short, bytes atomic.Int64
	mu           sync.Mutex
	routes       map[string]time.Time
	marking      atomic.Bool
	marks        map[uint32]bool
}

func newSink(ctx context.Context, echo bool) (*sink, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(8 << 20)
	k := &sink{conn: conn, addr: conn.LocalAddr().(*net.UDPAddr), echo: echo, routes: map[string]time.Time{}, marks: map[uint32]bool{}}
	for range 4 {
		go k.read()
	}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return k, nil
}

func (k *sink) read() {
	b := make([]byte, 2048)
	for {
		n, from, err := k.conn.ReadFromUDPAddrPort(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		if b[0]&0x80 != 0 {
			k.mu.Lock()
			if _, ok := k.routes[from.String()]; !ok {
				k.routes[from.String()] = time.Now()
			}
			k.mu.Unlock()
			continue
		}
		if k.marking.Load() && n >= 5 {
			k.mu.Lock()
			k.marks[binary.BigEndian.Uint32(b[1:5])] = true
			k.mu.Unlock()
			continue
		}
		k.short.Add(1)
		k.bytes.Add(int64(n))
		if k.echo {
			_, _ = k.conn.WriteToUDPAddrPort(b[:n], from)
		}
	}
}
