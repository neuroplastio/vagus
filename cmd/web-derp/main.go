// Command web-derp runs a QUIC relay or attaches a UDP backend to it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"neuroplast.io/web-derp/internal/credentials"
	"neuroplast.io/web-derp/pkg/endpoint"
	"neuroplast.io/web-derp/pkg/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: web-derp relay | connect | keygen | bootstrap | handoff (use -h after a command)")
	}
	switch args[0] {
	case "handoff":
		return nativeHandoff(ctx, args[1:])
	case "bootstrap":
		return bootstrap(ctx, args[1:])
	case "keygen":
		return keygen(args[1:])
	case "relay":
		return runRelay(ctx, args[1:])
	case "connect":
		return connect(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func keygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	path := f.String("out", "", "new endpoint identity file (PKCS#8 PEM)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("-out required")
	}
	pub, err := credentials.GenerateIdentity(*path)
	if err != nil {
		return err
	}
	fmt.Println(endpoint.RouteID(pub))
	return nil
}

func runRelay(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("relay", flag.ContinueOnError)
	public := f.String("public", "127.0.0.1:19452", "client UDP listen address")
	control := f.String("control", "127.0.0.1:19451", "endpoint UDP listen address")
	domain := f.String("domain", "", "routing DNS suffix without a port")
	certFile := f.String("cert", "", "control TLS certificate PEM")
	keyFile := f.String("key", "", "control TLS private key PEM")
	https := f.String("https", "", "shared HTTPS listen address for native handoff and/or browser admission")
	native := f.Bool("native-handoff", false, "serve native tailcat handoff on the HTTPS listener")
	admission := f.String("admission", "", "HTTPS TCP listen address for browser-only route admission")
	origins := f.String("allow-origins", "", "comma-separated exact page origins")
	rate := f.Int("admission-rate", 0, "attempts per minute per IPv4 address or IPv6 /64 (default 30)")
	secretFile := f.String("turnstile-secret-file", "", "require a Turnstile challenge using this secret file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *domain == "" || *certFile == "" || *keyFile == "" {
		return errors.New("-domain, -cert and -key required")
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", *public)
	if err != nil {
		return err
	}
	pub, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = pub.Close() }()
	ctrl, err := net.ListenPacket("udp", *control)
	if err != nil {
		return err
	}
	defer func() { _ = ctrl.Close() }()
	if *admission != "" {
		if *https != "" || *origins == "" {
			return errors.New("-admission requires -allow-origins and cannot be combined with -https")
		}
		*https = *admission
	}
	options := relay.HTTPSOptions{NativeHandoff: *native}
	if *origins != "" {
		options.Admission = &relay.Admission{Origins: strings.Split(*origins, ","), AttemptsPerMinute: *rate}
		if *secretFile != "" {
			b, err := os.ReadFile(*secretFile)
			if err != nil {
				return err
			}
			secret := strings.TrimSpace(string(b))
			if secret == "" {
				return errors.New("empty Turnstile secret")
			}
			options.Admission.Verify = turnstile(secret, &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
		}
	} else if *rate != 0 || *secretFile != "" {
		return errors.New("browser admission settings require -allow-origins")
	}
	if *https != "" {
		tcp, err := net.Listen("tcp", *https)
		if err != nil {
			return err
		}
		defer func() { _ = tcp.Close() }()
		return relay.ServeHTTPS(ctx, pub, ctrl, *domain, cert, tcp, options)
	}
	if options.Admission != nil || *native {
		return errors.New("enabled HTTPS services require -https or -admission")
	}
	return relay.Serve(ctx, pub, ctrl, *domain, cert)
}

func connect(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("connect", flag.ContinueOnError)
	control := f.String("relay", "", "relay control hostname:port")
	path := f.String("identity", "", "endpoint identity PEM from keygen")
	target := f.String("backend", "", "local QUIC service UDP address")
	ca := f.String("ca", "", "PEM root certificate for a private relay")
	mode := f.String("mode", endpoint.ModeStream, "stream or datagram")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || *target == "" || *control == "" {
		return errors.New("-identity, -backend and -relay required")
	}
	signer, err := credentials.ReadIdentity(*path)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", *target)
	if err != nil {
		return err
	}
	cfg := &tls.Config{}
	if *ca != "" {
		data, err := os.ReadFile(*ca)
		if err != nil {
			return err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(data) {
			return errors.New("invalid CA PEM")
		}
	}
	dial, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ep, err := endpoint.Dial(dial, *control, cfg, signer, *mode)
	if err != nil {
		return err
	}
	defer func() { _ = ep.Close() }()
	fmt.Fprintln(os.Stderr, "admitted", endpoint.RouteID(signer.Public().(ed25519.PublicKey)))
	return ep.ForwardUDP(ctx, addr)
}

func bootstrap(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	dir := f.String("dir", "", "new local credential directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir required")
	}
	key, err := credentials.Bootstrap(ctx, *dir)
	if err != nil {
		return err
	}
	fmt.Println(endpoint.RouteID(key))
	return nil
}
