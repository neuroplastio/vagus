// Command chat is a vagus example from end to end: a chat room that browsers
// reach through a relay.
//
// One process does everything a service behind a relay does:
//
//   - it embeds the connector (pkg/endpoint) and claims its name on the relay;
//   - it serves WebTransport on a loopback UDP port the connector forwards to,
//     with a short-lived certificate of its own that the relay never holds;
//   - it serves the page, which dials the room through the relay with
//     pkg/browser/web/client.mjs and pins that certificate's hash.
//
// Every browser tab is a separate client and a separate route through the
// relay. See README.md for how to run it.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"neuroplast.io/vagus/pkg/endpoint"
)

//go:embed index.html
var page []byte

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	relayAddr := flag.String("relay", "localhost:19451", "the relay's control address")
	ca := flag.String("ca", "", "the relay's CA certificate (PEM); system roots when empty")
	identity := flag.String("identity", "", "the endpoint's identity, from vagus keygen or vagus bootstrap")
	domain := flag.String("domain", "relay.test", "the relay's routing domain")
	publicPort := flag.Int("public-port", 19452, "the relay's public UDP port, as clients dial it")
	listen := flag.String("http", "localhost:8080", "where to serve the page (TCP)")
	client := flag.String("client", "../../pkg/browser/web/client.mjs", "the browser client module to serve")
	flag.Parse()
	if *identity == "" {
		return errors.New("-identity required")
	}
	module, err := os.ReadFile(*client)
	if err != nil {
		return fmt.Errorf("browser client: %w", err)
	}
	signer, err := readIdentity(*identity)
	if err != nil {
		return err
	}
	id := endpoint.RouteID(signer.Public().(ed25519.PublicKey))
	name := id + "." + *domain

	// The service's own certificate. A browser accepts a pinned certificate
	// only if it is ECDSA and valid for 14 days or less.
	cert, hash, err := pinnedCertificate(name, 10*24*time.Hour)
	if err != nil {
		return err
	}

	// WebTransport on loopback: the connector is its only client.
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer func() { _ = udp.Close() }()
	origin := "http://" + *listen
	room := newRoom()
	wt := newWebTransport(cert, origin, room)
	go func() { _ = wt.Serve(udp) }()
	defer func() { _ = wt.Close() }()

	// The connector, inside this process.
	relayTLS := &tls.Config{}
	if *ca != "" {
		b, err := os.ReadFile(*ca)
		if err != nil {
			return err
		}
		relayTLS.RootCAs = x509.NewCertPool()
		if !relayTLS.RootCAs.AppendCertsFromPEM(b) {
			return errors.New("invalid CA PEM")
		}
	}
	dial, cancel := context.WithTimeout(ctx, 15*time.Second)
	ep, err := endpoint.Dial(dial, *relayAddr, relayTLS, signer, endpoint.ModeStream)
	cancel()
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = ep.Close() }()
	forwarded := make(chan error, 1)
	go func() { forwarded <- ep.ForwardUDP(ctx, udp.LocalAddr().(*net.UDPAddr)) }()

	// The page, and what it needs to dial: the room's URL through the relay
	// and the hash to pin.
	config, err := json.Marshal(map[string]any{
		"url":    fmt.Sprintf("https://%s:%d/chat", name, *publicPort),
		"hashes": []string{hex.EncodeToString(hash[:])},
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("GET /client.mjs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = w.Write(module)
	})
	mux.HandleFunc("GET /config.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(config)
	})
	web := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- web.ListenAndServe() }()
	defer func() { _ = web.Close() }()

	slog.Info("admitted", "name", name)
	slog.Info("open the page", "url", origin)
	select {
	case <-ctx.Done():
		return nil
	case err := <-forwarded:
		return fmt.Errorf("relay link: %w", err)
	case err := <-served:
		return err
	}
}

func readIdentity(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("identity: expected a PKCS#8 PRIVATE KEY PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("identity: expected an Ed25519 key")
	}
	return signer, nil
}

func pinnedCertificate(name string, lifetime time.Duration) (*tls.Certificate, [32]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, [32]byte{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256.Sum256(der), nil
}

func newWebTransport(cert *tls.Certificate, origin string, r *room) *webtransport.Server {
	h3 := &http3.Server{TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}}
	webtransport.ConfigureHTTP3Server(h3)
	s := &webtransport.Server{
		H3: h3,
		// The relay admits any client that knows the name. The service decides
		// who may use it: here, only its own page.
		CheckOrigin: func(req *http.Request) bool { return req.Header.Get("Origin") == origin },
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/chat", func(w http.ResponseWriter, req *http.Request) {
		session, err := s.Upgrade(w, req)
		if err != nil {
			return
		}
		defer func() { _ = session.CloseWithError(0, "") }()
		stream, err := session.AcceptStream(session.Context())
		if err != nil {
			return
		}
		r.join(stream, session.RemoteAddr().String())
	})
	h3.Handler = mux
	return s
}

// room relays each line a member sends to every member.
type room struct {
	mu      sync.Mutex
	members map[*webtransport.Stream]struct{}
}

func newRoom() *room { return &room{members: make(map[*webtransport.Stream]struct{})} }

// join reads s's lines until it ends. A line is at most 1 KiB.
func (r *room) join(s *webtransport.Stream, from string) {
	r.mu.Lock()
	r.members[s] = struct{}{}
	count := len(r.members)
	r.mu.Unlock()
	slog.Info("joined", "via", from, "members", count)
	r.say(fmt.Sprintf("* someone joined (%d here)", count))
	defer func() {
		r.mu.Lock()
		delete(r.members, s)
		count := len(r.members)
		r.mu.Unlock()
		r.say(fmt.Sprintf("* someone left (%d here)", count))
	}()
	lines := bufio.NewScanner(s)
	lines.Buffer(make([]byte, 1024), 1024)
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" {
			r.say(line)
		}
	}
}

func (r *room) say(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range r.members {
		_ = s.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := s.Write([]byte(line + "\n")); err != nil {
			s.CancelRead(0)
		}
	}
}
