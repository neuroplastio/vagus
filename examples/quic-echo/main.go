// Command quic-echo is a route-pinned QUIC echo server and client.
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
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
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
	ln, err := quic.ListenAddr(*listen, &tls.Config{GetCertificate: leaf.get, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, nil)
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
		if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			r.cert, r.modified = &c, info.ModTime()
		} else if r.cert == nil {
			return nil, err
		}
	}
	return r.cert, nil
}
