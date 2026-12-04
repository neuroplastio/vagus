// Command vagus runs a QUIC relay or attaches a UDP backend to it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"neuroplast.io/vagus/internal/credentials"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
)

func main() {
	os.Exit(runMain())
}

func runMain() int {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "relay" {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		drain := make(chan struct{})
		sig := make(chan os.Signal, 2)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sig)
		go func() {
			select {
			case <-sig:
				close(drain)
			case <-ctx.Done():
				return
			}
			select {
			case <-sig:
				cancel()
			case <-ctx.Done():
			}
		}()
		err := runRelay(ctx, drain, args[1:])
		if err == nil || ctx.Err() != nil || errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := run(ctx, args)
	if err == nil || ctx.Err() != nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(os.Stderr, err)
	if errors.Is(err, connector.ErrReplaced) {
		return 3
	}
	return 1
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vagus relay | connect | keygen | bootstrap | handoff | version (use -h after a command)")
	}
	switch args[0] {
	case "version", "-version", "--version":
		return printVersion(os.Stdout)
	case "handoff":
		return nativeHandoff(ctx, args[1:])
	case "bootstrap":
		return bootstrap(ctx, args[1:])
	case "keygen":
		return keygen(args[1:])
	case "relay":
		return runRelay(ctx, nil, args[1:])
	case "connect":
		return connect(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func keygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	path := f.String("out", "", "new identity key file (PKCS#8 PEM)")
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
	fmt.Println(connector.RouteID(pub))
	return nil
}

func runRelay(ctx context.Context, drain <-chan struct{}, args []string) error {
	f := flag.NewFlagSet("relay", flag.ContinueOnError)
	public := f.String("public", "127.0.0.1:19452", "client UDP listen address")
	control := f.String("control", "127.0.0.1:19451", "connector control UDP listen address")
	domain := f.String("domain", "", "routing DNS suffix without a port")
	certFile := f.String("cert", "", "control TLS certificate PEM")
	keyFile := f.String("key", "", "control TLS private key PEM")
	https := f.String("https", "", "shared HTTPS listen address for native handoff and/or browser admission")
	native := f.Bool("native-handoff", false, "serve native route handoff on the HTTPS listener")
	admission := f.String("admission", "", "HTTPS TCP listen address for browser-only route admission")
	origins := f.String("allow-origins", "", "comma-separated exact page origins")
	rate := f.Int("admission-rate", 0, "attempts per minute per IPv4 address or IPv6 /64 (default 30)")
	secretFile := f.String("turnstile-secret-file", "", "require a Turnstile challenge using this secret file")
	unlimited := f.Bool("disable-per-source-limits", false, "lift the limits on each source address, for a load test from a few machines; never on a public relay")
	maxConnectors := f.Int("max-connectors", 0, "connectors attached at once (default 1024)")
	maxRoutes := f.Int("max-routes", 0, "public QUIC clients' routes at once, across connectors (default 1024)")
	maxSessions := f.Int("max-sessions", 0, "browser sessions at once (default 4096)")
	drainTimeout := f.Duration("drain-timeout", time.Hour, "maximum time to wait for client routes and sessions to drain or go idle on SIGINT/SIGTERM (0 exits immediately)")
	drainIdle := f.Duration("drain-idle", 10*time.Second, "quiet period with no bytes in either direction after which open routes and sessions count as idle during a drain")
	debug := f.Bool("debug", false, "log at debug level: Initials dropped for want of an admission ticket, failed connector admissions, dropped return datagrams")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *debug {
		slog.SetLogLoggerLevel(slog.LevelDebug)
	}
	if *domain == "" || *certFile == "" || *keyFile == "" {
		return errors.New("-domain, -cert and -key required")
	}
	if *drainTimeout < 0 {
		return errors.New("-drain-timeout must not be negative")
	}
	if *drainIdle <= 0 {
		return errors.New("-drain-idle must be positive")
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
	growBuffers(pub)
	var lc net.ListenConfig
	ctrl, err := lc.ListenPacket(ctx, "udp", *control)
	if err != nil {
		return err
	}
	defer func() { _ = ctrl.Close() }()
	if c, ok := ctrl.(*net.UDPConn); ok {
		growBuffers(c)
	}
	if *admission != "" {
		if *https != "" || *origins == "" {
			return errors.New("-admission requires -allow-origins and cannot be combined with -https")
		}
		*https = *admission
	}
	guard := newMemoryGuard()
	if guard.limit == 0 {
		slog.Warn("GOMEMLIMIT is unset: the relay won't turn new work away when it runs short of memory")
	}
	go guard.run(ctx)
	options := relay.Options{
		NativeHandoff:          *native,
		DisablePerSourceLimits: *unlimited,
		Limits:                 relay.Limits{Connectors: *maxConnectors, Routes: *maxRoutes, Sessions: *maxSessions},
		Overloaded:             guard.overloaded,
		Report:                 guard.report,
	}
	if drain != nil {
		if *drainTimeout == 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			go func() {
				select {
				case <-drain:
					cancel()
				case <-ctx.Done():
				}
			}()
		} else {
			options.Drain = drain
			options.DrainTimeout = *drainTimeout
			options.DrainIdle = *drainIdle
			options.DrainReport = guard.drain
		}
	}
	if *unlimited {
		if *https == "" {
			return errors.New("-disable-per-source-limits requires -https or -admission")
		}
		slog.Warn("no limits on any one source: this relay is for a load test only")
	}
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
		tcp, err := lc.Listen(ctx, "tcp", *https)
		if err != nil {
			return err
		}
		defer func() { _ = tcp.Close() }()
		options.HTTPS = tcp
	} else if options.Admission != nil || *native {
		return errors.New("enabled HTTPS services require -https or -admission")
	}
	return relay.Serve(ctx, pub, ctrl, *domain, cert, options)
}

func connect(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("connect", flag.ContinueOnError)
	control := f.String("relay", "", "relay control hostname:port")
	path := f.String("identity", "", "identity key PEM from keygen")
	target := f.String("backend", "", "local QUIC service UDP address")
	ca := f.String("ca", "", "PEM root certificate for a private relay")
	mode := f.String("mode", connector.ModeStream, "stream or datagram")
	leaves := f.String("leaf-dir", "", "keep the route's pinned TLS leaves here (cert.pem, key.pem for the backend) and publish their statement")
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
	var dir *leafDir
	if *leaves != "" {
		if dir, err = openLeafDir(*leaves, signer); err != nil {
			return err
		}
		if _, err := dir.rotate(time.Now()); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(os.Stderr, "warning: no -leaf-dir: clients can't pin this route's TLS, so they must trust the relay's operator")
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
	ep, err := connector.Dial(dial, *control, cfg, signer, *mode)
	if err != nil {
		return err
	}
	defer func() { _ = ep.Close() }()
	fmt.Fprintln(os.Stderr, "admitted", connector.RouteID(signer.Public().(ed25519.PublicKey)))
	if dir == nil {
		return ep.ForwardUDP(ctx, addr)
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go func() {
		if err := dir.keep(ctx, ep); err != nil {
			stop(err)
		}
	}()
	err = ep.ForwardUDP(ctx, addr)
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) && !errors.Is(ep.Err(), connector.ErrReplaced) {
		return cause
	}
	return err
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
	fmt.Println(connector.RouteID(key))
	return nil
}

const udpBuffer = 7 << 20

func growBuffers(c *net.UDPConn) {
	if err := c.SetReadBuffer(udpBuffer); err != nil {
		slog.Warn("UDP receive buffer", "error", err)
	}
	if err := c.SetWriteBuffer(udpBuffer); err != nil {
		slog.Warn("UDP send buffer", "error", err)
	}
}
