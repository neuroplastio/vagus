package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"neuroplast.io/vagus/pkg/handoff"
)

func nativeHandoff(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: handoff serve | offer | resolve")
	}
	f := flag.NewFlagSet("handoff "+args[0], flag.ContinueOnError)
	if args[0] == "serve" {
		addr := f.String("listen", "127.0.0.1:19451", "native HTTPS listen address (TCP)")
		cert := f.String("cert", "", "HTTPS certificate PEM")
		key := f.String("key", "", "HTTPS private key PEM")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *cert == "" || *key == "" || f.NArg() != 0 {
			return errors.New("handoff serve requires -cert and -key")
		}
		h, err := handoff.NewServer()
		if err != nil {
			return err
		}
		s := &http.Server{Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", *addr)
		if err != nil {
			return err
		}
		defer func() { _ = ln.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = s.Close() })
		defer stop()
		return s.ServeTLS(ln, *cert, *key)
	}
	if args[0] != "offer" && args[0] != "resolve" {
		return errors.New("usage: handoff serve | offer | resolve")
	}
	origin := f.String("relay", "", "HTTPS handoff service origin")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || *origin == "" {
		return errors.New("specify -relay and supply the route or invitation on stdin")
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil {
		return err
	}
	if len(b) > 4096 {
		return errors.New("input too large")
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	action := handoff.Offer
	if args[0] == "resolve" {
		action = handoff.Resolve
	}
	result, err := action(timeout, http.DefaultClient, *origin, strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, result)
	return err
}
