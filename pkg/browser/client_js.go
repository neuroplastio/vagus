//go:build js && wasm

// Package browser connects a browser Wasm application to a WebTransport backend.
// Load web/client.mjs and call its install function before starting Wasm.
package browser

import (
	"context"
	"errors"
	"syscall/js"
)

// Session multiplexes streams on one browser WebTransport connection.
type Session struct {
	transport js.Value
	done      chan struct{}
}

// ErrNoDetails is FetchDetails's error when the relay holds none for the
// endpoint: it is not registered there, or has published nothing.
var ErrNoDetails = errors.New("browser: the relay holds no details for this endpoint")

// FetchDetails reads the details the endpoint routeID last published at the
// relay whose admission origin is admissionURL. They are as the endpoint
// sent them: verify them before trusting them.
func FetchDetails(ctx context.Context, admissionURL, routeID string) ([]byte, error) {
	fetch := js.Global().Get("webDerpDetails")
	if fetch.Type() != js.TypeFunction {
		return nil, errors.New("browser: call install() from web/client.mjs before starting Wasm")
	}
	controller := js.Global().Get("AbortController").New()
	opts := js.Global().Get("Object").New()
	opts.Set("signal", controller.Get("signal"))
	select {
	case r := <-observe(fetch.Invoke(admissionURL, routeID, opts)):
		if r.err != nil {
			return nil, r.err
		}
		if r.value.IsNull() {
			return nil, ErrNoDetails
		}
		b := make([]byte, r.value.Length())
		js.CopyBytesToGo(b, r.value)
		return b, nil
	case <-ctx.Done():
		controller.Call("abort")
		return nil, ctx.Err()
	}
}

// Done is closed when the session ends, closed by either side or lost.
func (s *Session) Done() <-chan struct{} { return s.done }

// Dial waits for the backend handshake. No certificateHashes selects browser
// PKI. Otherwise the SHA-256 digest of the DER-encoded backend leaf must be
// one of them. The context bounds the handshake. Close the returned session
// to end its lifetime.
func Dial(ctx context.Context, url string, certificateHashes [][32]byte) (*Session, error) {
	return dial(ctx, url, certificateHashes, "")
}

// DialAdmitted obtains a fresh hostname from the relay for this connection.
// Install a getChallenge callback on the page when the relay requires one.
func DialAdmitted(ctx context.Context, url string, certificateHashes [][32]byte, admissionURL string) (*Session, error) {
	if admissionURL == "" {
		return nil, errors.New("browser: missing admission URL")
	}
	return dial(ctx, url, certificateHashes, admissionURL)
}

func dial(ctx context.Context, url string, certificateHashes [][32]byte, admissionURL string) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dial := js.Global().Get("webDerpDial")
	if dial.Type() != js.TypeFunction {
		return nil, errors.New("browser: call install() from web/client.mjs before starting Wasm")
	}
	controller := js.Global().Get("AbortController").New()
	opts := js.Global().Get("Object").New()
	opts.Set("signal", controller.Get("signal"))
	if admissionURL != "" {
		opts.Set("admissionURL", admissionURL)
	}
	if len(certificateHashes) > 0 {
		hashes := js.Global().Get("Array").New(len(certificateHashes))
		for i, h := range certificateHashes {
			hashes.SetIndex(i, bytesToJS(h[:]))
		}
		opts.Set("certificateHashes", hashes)
	}

	ready := observe(dial.Invoke(url, opts))
	select {
	case r := <-ready:
		if r.err != nil {
			return nil, r.err
		}
		s := &Session{transport: r.value, done: make(chan struct{})}
		closed := observe(r.value.Get("closed"))
		go func() { <-closed; close(s.done) }()
		return s, nil
	case <-ctx.Done():
		controller.Call("abort")
		// If ready won the race inside JavaScript, the caller still owns a
		// live session. Close it before returning the cancellation.
		if r := <-ready; r.err == nil {
			r.value.Call("close")
		}
		return nil, ctx.Err()
	}
}

// OpenStream opens an independent, ordered bidirectional byte stream.
func (s *Session) OpenStream() (*Stream, error) {
	r := <-observe(s.transport.Call("createBidirectionalStream"))
	if r.err != nil {
		return nil, r.err
	}
	return &Stream{
		reader: r.value.Get("readable").Call("getReader"),
		writer: r.value.Get("writable").Call("getWriter"),
	}, nil
}

// Close terminates the session and all its streams. Repeated calls are safe.
func (s *Session) Close() error {
	s.transport.Call("close")
	return nil
}

func bytesToJS(b []byte) js.Value {
	v := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(v, b)
	return v
}

type result struct {
	value js.Value
	err   error
}

// A buffered result lets the JavaScript callback return to its event loop even
// when the Go caller is canceling. Each promise settles exactly once.
func observe(promise js.Value) <-chan result {
	done := make(chan result, 1)
	var resolve, reject js.Func
	settle := func(r result) {
		resolve.Release()
		reject.Release()
		done <- r
	}
	resolve = js.FuncOf(func(_ js.Value, args []js.Value) any {
		settle(result{value: args[0]})
		return nil
	})
	reject = js.FuncOf(func(_ js.Value, args []js.Value) any {
		settle(result{err: errors.New(js.Global().Get("String").Invoke(args[0]).String())})
		return nil
	})
	promise.Call("then", resolve, reject)
	return done
}
