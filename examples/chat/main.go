// Command chat is an end-to-end WebTransport chat room behind a vagus relay.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/pin/pintls"
)

//go:embed index.html
var page []byte

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func run(ctx context.Context) error {
	relayAddr := flag.String("relay", "localhost:19451", "the relay's control address")
	ca := flag.String("ca", "", "the relay's CA certificate (PEM); system roots when empty")
	identity := flag.String("identity", "", "the connector's identity key, from vagus keygen or vagus bootstrap")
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
	id := connector.RouteID(signer.Public().(ed25519.PublicKey))
	name := id + "." + *domain

	leaves := pintls.NewKeyring(signer)
	if _, err := leaves.Rotate(time.Now()); err != nil {
		return err
	}

	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer func() { _ = udp.Close() }()
	origin := "http://" + *listen
	room := newRoom()
	wt := newWebTransport(leaves, origin, room)
	go func() { _ = wt.Serve(udp) }()
	defer func() { _ = wt.Close() }()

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
	ep, err := connector.Dial(dial, *relayAddr, relayTLS, signer, connector.ModeStream)
	cancel()
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = ep.Close() }()
	forwarded := make(chan error, 1)
	go func() { forwarded <- ep.ForwardUDP(ctx, udp.LocalAddr().(*net.UDPAddr)) }()

	var statement atomic.Pointer[[]byte]
	publish := func() error {
		st, err := leaves.Statement(nil)
		if err != nil {
			return err
		}
		statement.Store(&st)
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return ep.Publish(c, st)
	}
	if err := publish(); err != nil {
		return fmt.Errorf("publish statement: %w", err)
	}
	rotated := make(chan error, 1)
	go func() {
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				if changed, err := leaves.Rotate(now); err != nil {
					rotated <- err
					return
				} else if changed {
					if err := publish(); err != nil {
						rotated <- err
						return
					}
				}
			}
		}
	}()
	url := "https://" + net.JoinHostPort(name, strconv.Itoa(*publicPort)) + "/chat"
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
		st := statement.Load()
		config, err := json.Marshal(map[string]any{"url": url, "statement": hex.EncodeToString(*st)})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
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
	case err := <-rotated:
		return fmt.Errorf("rotate leaves: %w", err)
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

func newWebTransport(leaves *pintls.Keyring, origin string, r *room) *webtransport.Server {
	h3 := &http3.Server{TLSConfig: &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return leaves.Certificate(time.Now()), nil
		},
		NextProtos:       []string{http3.NextProtoH3},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	webtransport.ConfigureHTTP3Server(h3)
	s := &webtransport.Server{
		H3:          h3,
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

type room struct {
	mu      sync.Mutex
	members map[*webtransport.Stream]struct{}
}

func newRoom() *room { return &room{members: make(map[*webtransport.Stream]struct{})} }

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
