package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"neuroplast.io/vagus/internal/credentials"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
	"neuroplast.io/vagus/pkg/session"
)

func reservePort(t *testing.T, network string) string {
	t.Helper()
	if network == "tcp4" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().String()
	_ = c.Close()
	return addr
}

func buildVagus(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vagus")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build vagus: %v\n%s", err, out)
	}
	return bin
}

// First SIGINT starts draining and logs the start and end drain load lines;
// with an open session a second SIGINT exits 0 immediately.
func TestRelaySignalDrainAndSecondInterrupt(t *testing.T) {
	bin := buildVagus(t)
	state := filepath.Join(t.TempDir(), "local")
	if _, err := credentials.Bootstrap(t.Context(), state); err != nil {
		t.Fatal(err)
	}
	key, err := credentials.ReadIdentity(filepath.Join(state, "endpoint.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(state, "control.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	publicAddr := reservePort(t, "udp4")
	controlAddr := reservePort(t, "udp4")
	httpsAddr := reservePort(t, "tcp4")

	var logs bytes.Buffer
	cmd := exec.CommandContext(t.Context(), bin, "relay",
		"-public", publicAddr,
		"-control", controlAddr,
		"-https", httpsAddr,
		"-domain", "relay.test",
		"-cert", filepath.Join(state, "control.pem"),
		"-key", filepath.Join(state, "control.key"),
		"-drain-timeout", "1m",
		"-drain-idle", "1m",
	)
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Wait until the relay is accepting control connections.
	var ep *connector.Conn
	for range 50 {
		ep, err = connector.Dial(ctx, controlAddr, &tls.Config{ServerName: "localhost", RootCAs: roots}, key, connector.ModeStream, connector.WithSessions())
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial relay: %v\n%s", err, logs.String())
	}
	defer func() { _ = ep.Close() }()

	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ep.SetNoiseKeys([]*ecdh.PrivateKey{noiseKey})
	go func() {
		s, err := ep.AcceptSession(ctx)
		if err != nil {
			return
		}
		<-ctx.Done()
		_ = s.Close()
	}()

	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "localhost", RootCAs: roots}}}
	defer httpClient.CloseIdleConnections()
	route := connector.RouteID(key.Public().(ed25519.PublicKey))
	ws, _, err := websocket.Dial(ctx, "wss://"+httpsAddr+relay.SessionPath+route, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Origin": {"https://app.example"}},
	})
	if err != nil {
		t.Fatalf("dial session ws: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	s, err := session.Dial(ctx, websocket.NetConn(ctx, ws, websocket.MessageBinary), route, noiseKey.PublicKey(), "/app")
	if err != nil {
		t.Fatalf("session dial: %v", err)
	}
	defer func() { _ = s.Close() }()

	// First SIGINT starts draining; the open session keeps the relay up.
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		t.Fatalf("relay exited on first SIGINT with open session (err=%v):\n%s", err, logs.String())
	case <-time.After(300 * time.Millisecond):
	}

	// Second SIGINT exits immediately with exit code 0.
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("relay exited non-zero on second SIGINT: %v\n%s", err, logs.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("relay did not exit on second SIGINT:\n%s", logs.String())
	}

	out := logs.String()
	if !strings.Contains(out, "relay drain") || !strings.Contains(out, "reason=started") || !strings.Contains(out, "reason=canceled") {
		t.Fatalf("expected drain start and canceled lines in stderr:\n%s", out)
	}
}
