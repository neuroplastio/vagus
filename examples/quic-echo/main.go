// Command quic-echo is a QUIC echo service and client for trying vagus on one
// machine. The service answers each stream with what it read. Its
// certificate is self-signed for a wildcard name and written to a file, so
// the client can check that it reached the service and not the relay.
//
//	quic-echo serve -listen 127.0.0.1:4443 -domain relay.test -cert-out echo.pem
//	quic-echo dial -via 127.0.0.1:19452 -name <route-id>.relay.test -ca echo.pem hello
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

const alpn = "vagus-echo"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return serve(ctx, args[1:])
		case "dial":
			return dial(ctx, args[1:])
		}
	}
	return errors.New("usage: quic-echo serve | dial (use -h after a command)")
}

func serve(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := f.String("listen", "127.0.0.1:4443", "UDP listen address")
	domain := f.String("domain", "relay.test", "the relay's routing domain: the certificate covers *.<domain>")
	out := f.String("cert-out", "", "where to write the service's certificate (PEM)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-cert-out required")
	}
	cert, err := selfSigned("*." + *domain)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o644); err != nil {
		return err
	}
	ln, err := quic.ListenAddr(*listen, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	fmt.Fprintln(os.Stderr, "echo: serving on", ln.Addr())
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "echo: connection from", c.RemoteAddr(), "for", c.ConnectionState().TLS.ServerName)
		go func() {
			for {
				s, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = s.Close() }()
					_, _ = io.Copy(s, io.LimitReader(s, 64<<10))
				}()
			}
		}()
	}
}

func dial(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("dial", flag.ContinueOnError)
	via := f.String("via", "127.0.0.1:19452", "UDP address to send to: the relay's public address")
	name := f.String("name", "", "the service's name, <route-id>.<domain>, sent as the TLS server name")
	ca := f.String("ca", "", "the service's certificate (PEM), from serve -cert-out")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *name == "" || *ca == "" {
		return errors.New("-name and -ca required")
	}
	b, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return errors.New("invalid certificate PEM")
	}
	msg := strings.Join(f.Args(), " ")
	if msg == "" {
		msg = "hello"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, *via, &tls.Config{ServerName: *name, RootCAs: roots, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(s, msg); err != nil {
		return err
	}
	_ = s.Close()
	reply, err := io.ReadAll(io.LimitReader(s, 64<<10))
	if err != nil {
		return err
	}
	fmt.Println(string(reply))
	return nil
}

func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
