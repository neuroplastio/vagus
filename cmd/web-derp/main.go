// Command web-derp runs a QUIC relay or attaches a UDP backend to it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	webderp "neuroplast.io/web-derp"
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
		return errors.New("usage: web-derp relay | connect | keygen (use -h after a command)")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:])
	case "relay":
		return relay(ctx, args[1:])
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(*path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(*path)
		return err
	}
	fmt.Println(webderp.RouteID(pub))
	return nil
}

func relay(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("relay", flag.ContinueOnError)
	public := f.String("public", "127.0.0.1:19452", "client UDP listen address")
	control := f.String("control", "127.0.0.1:19451", "endpoint UDP listen address")
	domain := f.String("domain", "", "routing DNS suffix without a port")
	certFile := f.String("cert", "", "control TLS certificate PEM")
	keyFile := f.String("key", "", "control TLS private key PEM")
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
	defer pub.Close()
	ctrl, err := net.ListenPacket("udp", *control)
	if err != nil {
		return err
	}
	defer ctrl.Close()
	return webderp.Serve(ctx, pub, ctrl, *domain, cert)
}

func connect(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("connect", flag.ContinueOnError)
	control := f.String("relay", "", "relay control hostname:port")
	path := f.String("identity", "", "endpoint identity PEM from keygen")
	target := f.String("backend", "", "local QUIC service UDP address")
	ca := f.String("ca", "", "PEM root certificate for a private relay")
	mode := f.String("mode", "stream", "stream or datagram")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || *target == "" || *control == "" {
		return errors.New("-identity, -backend and -relay required")
	}
	signer, err := readIdentity(*path)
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
	ep, err := webderp.Dial(dial, *control, cfg, signer, *mode)
	if err != nil {
		return err
	}
	defer ep.Close()
	fmt.Fprintln(os.Stderr, "admitted", webderp.RouteID(signer.Public().(ed25519.PublicKey)))
	return ep.ForwardUDP(ctx, addr)
}

func readIdentity(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, errors.New("expected a PKCS#8 PRIVATE KEY")
	}
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 identity")
	}
	return signer, nil
}
