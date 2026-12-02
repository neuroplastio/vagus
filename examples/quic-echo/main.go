// Command quic-echo is a QUIC echo service and client for trying vagus on one
// machine. The service answers each stream with what it read. It presents the
// pinned leaf `vagus connect -leaf-dir` keeps for its route, and the client
// accepts only a leaf the route's key signed, so it can tell it reached the
// service and not the relay.
//
//	vagus connect ... -leaf-dir leaves
//	quic-echo serve -listen 127.0.0.1:4443 -leaf-dir leaves
//	quic-echo dial -via 127.0.0.1:19452 -name <route-id>.relay.test hello
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/pin/pintls"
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
	dir := f.String("leaf-dir", "", "the directory vagus connect -leaf-dir keeps the route's leaf in")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-leaf-dir required")
	}
	leaf := &reloading{dir: *dir}
	ln, err := quic.ListenAddr(*listen, &tls.Config{GetCertificate: leaf.get, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}, nil)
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
	if err := f.Parse(args); err != nil {
		return err
	}
	route, _, ok := strings.Cut(*name, ".")
	if !ok {
		return errors.New("-name <route-id>.<domain> required")
	}
	msg := strings.Join(f.Args(), " ")
	if msg == "" {
		msg = "hello"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The route ID is the pin: the client accepts the service's leaf only if
	// the route's key signed it, whoever forwards the packets.
	cfg := pintls.ClientConfig(route, &tls.Config{ServerName: *name, NextProtos: []string{alpn}})
	c, err := quic.DialAddr(ctx, *via, cfg, nil)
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

// reloading presents the leaf in dir, and reads it again when cert.pem
// changes, as vagus connect rotates it.
type reloading struct {
	dir string

	mu       sync.Mutex
	modified time.Time
	cert     *tls.Certificate
}

func (r *reloading) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	certFile, keyFile := filepath.Join(r.dir, "cert.pem"), filepath.Join(r.dir, "key.pem")
	info, err := os.Stat(certFile)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, err
	}
	if r.cert == nil || !info.ModTime().Equal(r.modified) {
		// A pair caught between the connector's two writes doesn't load: the
		// last good one is served until the next handshake.
		if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			r.cert, r.modified = &c, info.ModTime()
		} else if r.cert == nil {
			return nil, err
		}
	}
	return r.cert, nil
}
