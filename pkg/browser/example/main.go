//go:build js && wasm

// This page expects a backend that echoes a stream through FIN: over
// WebTransport, or a connector's sessions through the relay's WebSocket.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"syscall/js"
	"time"

	"neuroplast.io/vagus/pkg/browser"
)

func main() {
	page := js.Global().Get("document")
	output := page.Call("getElementById", "result")
	form := page.Call("getElementById", "echo")
	form.Call("addEventListener", "submit", js.FuncOf(func(_ js.Value, args []js.Value) any {
		args[0].Call("preventDefault")
		url := page.Call("getElementById", "url").Get("value").String()
		relay := page.Call("getElementById", "relay").Get("value").String()
		hash := page.Call("getElementById", "pin").Get("value").String()
		output.Set("textContent", "Connecting…")
		// Browser promise callbacks need the JavaScript event loop to run.
		go func() {
			if transport, err := echo(url, hash, relay); err != nil {
				output.Set("textContent", err.Error())
			} else {
				output.Set("textContent", "Echo verified on both streams, over "+transport+".")
			}
		}()
		return nil
	}))
	page.Call("getElementById", "send").Set("disabled", false)
	select {}
}

func echo(url, hash, relay string) (string, error) {
	opts := browser.Options{RelayURL: relay}
	if hash != "" {
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != 32 {
			return "", errors.New("enter the 64 hex digits of the backend certificate SHA-256")
		}
		opts.CertificateHashes = [][32]byte{[32]byte(b)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := browser.Dial(ctx, url, opts)
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()
	timer := time.AfterFunc(10*time.Second, func() { _ = session.Close() })
	defer timer.Stop()
	for _, message := range []string{"first stream", "second stream"} {
		stream, err := session.OpenStream()
		if err != nil {
			return "", err
		}
		if _, err := stream.Write([]byte(message)); err != nil {
			return "", err
		}
		if err := stream.CloseWrite(); err != nil {
			return "", err
		}
		// Read in small pieces to demonstrate byte-stream semantics.
		var reply bytes.Buffer
		var b [4]byte
		for {
			n, err := stream.Read(b[:])
			reply.Write(b[:n])
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", err
			}
		}
		if err := stream.Close(); err != nil {
			return "", err
		}
		if reply.String() != message {
			return "", errors.New("backend returned a different payload")
		}
	}
	return string(session.Transport()), nil
}
