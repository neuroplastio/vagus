//go:build js && wasm

// Package browser connects a browser Wasm application to a WebTransport backend.
// Load web/client.mjs and call its install function before starting Wasm.
package browser

import (
	"context"
	"errors"
	"strings"
	"syscall/js"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// Session multiplexes streams on one browser WebTransport connection.
type Session struct {
	transport js.Value
	done      chan struct{}
}

// ErrNoStatement is the error when there is no statement to pin: the relay
// holds none for the route, or Options names no relay to fetch one from.
var ErrNoStatement = errors.New("browser: no statement for this route")

// ErrNoWebTransport: this browser has no WebTransport.
var ErrNoWebTransport = errors.New("browser: this browser has no WebTransport")

// ErrNoHashPinning: this browser's WebTransport ignores
// serverCertificateHashes, so a pinned dial would fall back to Web PKI
// unnoticed. Dial refuses instead.
var ErrNoHashPinning = errors.New("browser: this browser's WebTransport can't pin a certificate")

// refusals are client.mjs's refusal codes Go names.
var refusals = map[string]error{
	"no-statement":    ErrNoStatement,
	"wrong-route":     pin.ErrWrongRoute,
	"no-valid-leaf":   pin.ErrNoValidLeaf,
	"no-webtransport": ErrNoWebTransport,
	"no-hash-pinning": ErrNoHashPinning,
}

// Options says how Dial pins the service. The first of these it has decides:
//
//   - CertificateHashes: SHA-256 digests the page already trusts.
//   - Statement: the route's statement, from FetchStatement or the page's own
//     channel, checked against the route ID with pin.Verify.
//   - RelayURL: where Dial fetches the statement, then checks it the same way.
//
// Without any of them, Dial refuses with ErrNoStatement, unless
// TrustRelayOperator is set: then it trusts browser PKI, which the relay's
// operator controls for its domain.
type Options struct {
	// RelayURL is the relay's HTTPS origin, such as https://relay.example.
	RelayURL string
	// Admission asks RelayURL for a ticket first, for a relay run with
	// -allow-origins. Install a getChallenge callback when it requires one.
	Admission          bool
	Statement          []byte
	CertificateHashes  [][32]byte
	TrustRelayOperator bool
	// Now is when the statement's leaves must be valid; zero means now.
	Now time.Time
}

// FetchStatement reads the statement route routeID's service last published at
// the relay at relayURL, as bytes, or ErrNoStatement. Check it with
// pin.Verify before trusting it, or hand it to Dial in Options.Statement.
func FetchStatement(ctx context.Context, relayURL, routeID string) ([]byte, error) {
	fetch := js.Global().Get("vagusFetchStatement")
	if fetch.Type() != js.TypeFunction {
		return nil, errNotInstalled
	}
	controller := js.Global().Get("AbortController").New()
	opts := js.Global().Get("Object").New()
	opts.Set("signal", controller.Get("signal"))
	select {
	case r := <-observe(fetch.Invoke(relayURL, routeID, opts)):
		if r.err != nil {
			return nil, r.err
		}
		if r.value.IsNull() {
			return nil, ErrNoStatement
		}
		b := make([]byte, r.value.Length())
		js.CopyBytesToGo(b, r.value)
		return b, nil
	case <-ctx.Done():
		controller.Call("abort")
		return nil, ctx.Err()
	}
}

var errNotInstalled = errors.New("browser: call install() from web/client.mjs before starting Wasm")

// Done is closed when the session ends, closed by either side or lost.
func (s *Session) Done() <-chan struct{} { return s.done }

// Dial opens a WebTransport session to url, https://<route ID>.<domain>/...,
// pinned as opts says. It checks a statement here, in Go, and hands the
// browser only the verified hashes. It returns pin.ErrWrongRoute,
// pin.ErrNoValidLeaf, ErrNoStatement, ErrNoWebTransport and ErrNoHashPinning
// by name. The context bounds the
// handshake. Close the returned session to end its lifetime.
func Dial(ctx context.Context, url string, opts Options) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dial := js.Global().Get("vagusDial")
	if dial.Type() != js.TypeFunction {
		return nil, errNotInstalled
	}
	hashes := opts.CertificateHashes
	if len(hashes) == 0 && (opts.Statement != nil || opts.RelayURL != "") {
		route, err := routeOf(url)
		if err != nil {
			return nil, err
		}
		statement := opts.Statement
		if statement == nil {
			if statement, err = FetchStatement(ctx, opts.RelayURL, route); err != nil {
				return nil, err
			}
		}
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		st, err := pin.Verify(statement, route, now)
		if err != nil {
			return nil, err
		}
		for _, l := range st.Leaves {
			hashes = append(hashes, l.SHA256)
		}
	}
	if len(hashes) == 0 && !opts.TrustRelayOperator {
		return nil, ErrNoStatement
	}

	controller := js.Global().Get("AbortController").New()
	o := js.Global().Get("Object").New()
	o.Set("signal", controller.Get("signal"))
	if opts.RelayURL != "" {
		o.Set("relayURL", opts.RelayURL)
	}
	o.Set("admission", opts.Admission)
	o.Set("trustRelayOperator", opts.TrustRelayOperator)
	if len(hashes) > 0 {
		list := js.Global().Get("Array").New(len(hashes))
		for i, h := range hashes {
			list.SetIndex(i, bytesToJS(h[:]))
		}
		o.Set("certificateHashes", list)
	}

	ready := observe(dial.Invoke(url, o))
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

// routeOf is the route ID url names: its host's first label.
func routeOf(url string) (string, error) {
	host, ok := strings.CutPrefix(url, "https://")
	if !ok {
		return "", errors.New("browser: expected an https:// URL")
	}
	route, _, _ := strings.Cut(host, ".")
	if len(route) != 52 {
		return "", errors.New("browser: the URL's first label is not a route ID")
	}
	return route, nil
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
		settle(result{err: jsError(args[0])})
		return nil
	})
	promise.Call("then", resolve, reject)
	return done
}

// jsError is a rejection as a Go error: a refusal client.mjs names, by its
// Go name, else the value's text.
func jsError(v js.Value) error {
	if v.Type() == js.TypeObject {
		if code := v.Get("code"); code.Type() == js.TypeString {
			if err, ok := refusals[code.String()]; ok {
				return err
			}
		}
	}
	return errors.New(js.Global().Get("String").Invoke(v).String())
}
