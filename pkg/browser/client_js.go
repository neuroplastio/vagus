//go:build js && wasm

// Package browser connects a browser Wasm application to a service behind a
// vagus relay: over WebTransport, or, when that can't connect (a network
// that blocks UDP), over a WebSocket to the relay with Noise inside (package
// session). Load web/client.mjs and call its install function before
// starting Wasm.
package browser

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"net/url"
	"strings"
	"syscall/js"
	"time"

	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/session"
)

// Transport is what a Session runs on.
type Transport string

const (
	TransportWebTransport Transport = "webtransport"
	TransportWebSocket    Transport = "websocket"
)

// fallbackAfter is how long Dial gives WebTransport before it also tries the
// WebSocket. The first to connect wins.
const fallbackAfter = 1500 * time.Millisecond

// Session multiplexes streams on one connection to the service.
type Session struct {
	transport js.Value         // WebTransport
	sess      *session.Session // WebSocket
	done      <-chan struct{}
}

// Transport says what the session runs on: TransportWebTransport or
// TransportWebSocket.
func (s *Session) Transport() Transport {
	if s.sess != nil {
		return TransportWebSocket
	}
	return TransportWebTransport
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
	// RouteID, set for a direct dial, names the route the URL reaches
	// without a relay, such as https://192.168.1.20:8733/ on the LAN.
	// Statement or CertificateHashes pins it; RelayURL, Admission and
	// TrustRelayOperator are refused with it, and there is no WebSocket
	// fallback.
	RouteID string
	// RelayURL is the relay's HTTPS origin, such as https://relay.example.
	RelayURL string
	// Admission asks RelayURL for a ticket first, for a relay run with
	// -allow-origins. Install a getChallenge callback when it requires one.
	Admission bool
	// Pass is the route's pass for this page, from the service, and
	// SignAdmission signs with the pass's client key: with both, admission
	// asks no challenge. A pass the relay refuses falls back to the
	// challenge.
	Pass          []byte
	SignAdmission func(message []byte) ([]byte, error)
	// ClearanceKey is the page's Ed25519 public key: a relay that asks a
	// challenge answers a passed one with a clearance for it, handed to
	// OnClearance, which the page presents as Pass, signing with the key.
	// OnClearance runs on a goroutine of its own, with a copy.
	ClearanceKey       ed25519.PublicKey
	OnClearance        func(clearance []byte)
	Statement          []byte
	CertificateHashes  [][32]byte
	TrustRelayOperator bool
	// Now is when the statement's leaves must be valid; zero means now.
	Now time.Time
	// WebTransportOnly keeps Dial from falling back to a WebSocket through
	// RelayURL when WebTransport doesn't connect within 1.5 seconds, or
	// fails. The fallback needs a statement that lists Noise keys.
	WebTransportOnly bool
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

// Dial opens a session to url, https://<route ID>.<domain>/..., or with
// opts.RouteID any https:// URL dialed directly, pinned as opts says. It checks a statement here, in Go, and hands the browser only
// the verified hashes. Unless opts.WebTransportOnly, when the statement lists
// Noise keys and opts names the relay, it also tries a WebSocket through the
// relay once WebTransport has failed or had 1.5 seconds, and returns the
// first to connect. It returns pin.ErrWrongRoute, pin.ErrNoValidLeaf,
// ErrNoStatement, ErrNoWebTransport and ErrNoHashPinning by name. The
// context bounds the handshake. Close the returned session to end its
// lifetime.
func Dial(ctx context.Context, url string, opts Options) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if js.Global().Get("vagusDial").Type() != js.TypeFunction {
		return nil, errNotInstalled
	}
	if opts.RouteID != "" {
		if opts.RelayURL != "" || opts.Admission || opts.TrustRelayOperator {
			return nil, errors.New("browser: RouteID is for direct dials: drop RelayURL, Admission and TrustRelayOperator")
		}
		if !isRouteID(opts.RouteID) {
			return nil, errors.New("browser: RouteID is not a route ID")
		}
		if _, err := httpsURL(url); err != nil {
			return nil, err
		}
	}
	// A ticket comes with the route's statement, so admission goes first. A
	// challenge the page answers takes as long as the person does: the
	// fallback's timer starts once WebTransport's ticket is in hand.
	var ticket string
	var admitted []byte
	if opts.Admission {
		a, err := fetchTicket(ctx, opts, url)
		if err != nil {
			return nil, err
		}
		ticket, admitted = a.ticket, a.statement
		// A clearance the challenge just brought spares the WebSocket's
		// ticket a second challenge; it replaces a pass the relay refused.
		if a.clearance != nil && opts.SignAdmission != nil {
			opts.Pass = a.clearance
		}
	}
	var noiseKey *ecdh.PublicKey
	var route string
	hashes := opts.CertificateHashes
	if len(hashes) == 0 && (opts.Statement != nil || opts.RelayURL != "") {
		route = opts.RouteID
		if route == "" {
			var err error
			if route, err = routeOf(url); err != nil {
				return nil, err
			}
		}
		statement := opts.Statement
		if statement == nil {
			statement = admitted
		}
		if statement == nil {
			var err error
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
		noiseKey = newestNoiseKey(st.NoiseKeys)
	}
	if len(hashes) == 0 && !opts.TrustRelayOperator {
		return nil, ErrNoStatement
	}
	if opts.WebTransportOnly || opts.RelayURL == "" || noiseKey == nil {
		return dialWebTransport(ctx, url, opts, hashes, ticket)
	}
	return race(ctx,
		func(ctx context.Context) (*Session, error) { return dialWebTransport(ctx, url, opts, hashes, ticket) },
		func(ctx context.Context) (*Session, error) { return dialWebSocket(ctx, url, opts, route, noiseKey) })
}

// newestNoiseKey is the valid Noise key with the latest NotAfter, or nil.
func newestNoiseKey(keys []pin.NoiseKey) *ecdh.PublicKey {
	var newest *pin.NoiseKey
	for i := range keys {
		if newest == nil || keys[i].NotAfter.After(newest.NotAfter) {
			newest = &keys[i]
		}
	}
	if newest == nil {
		return nil
	}
	k, err := ecdh.X25519().NewPublicKey(newest.Key[:])
	if err != nil {
		return nil
	}
	return k
}

type attempt struct {
	s         *Session
	err       error
	websocket bool
}

// race runs webTransport, then webSocket once webTransport has failed or had
// fallbackAfter, and returns the first session; it closes one that connects
// later. When both fail, it returns both errors.
func race(ctx context.Context, webTransport, webSocket func(context.Context) (*Session, error)) (*Session, error) {
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan attempt, 2)
	run := func(dial func(context.Context) (*Session, error), ws bool) {
		s, err := dial(ctx)
		results <- attempt{s, err, ws}
	}
	go run(webTransport, false)
	timer := time.NewTimer(fallbackAfter)
	defer timer.Stop()
	running, fellBack := 1, false
	fallBack := func() {
		if !fellBack {
			fellBack = true
			running++
			go run(webSocket, true)
		}
	}
	var wtErr, wsErr error
	for {
		select {
		case <-timer.C:
			fallBack()
			continue
		case r := <-results:
			running--
			if r.err == nil {
				cancel()
				if running > 0 {
					go func() {
						if late := <-results; late.err == nil {
							_ = late.s.Close()
						}
					}()
				}
				return r.s, nil
			}
			if r.websocket {
				wsErr = r.err
			} else {
				wtErr = r.err
				fallBack()
			}
			if running == 0 {
				cancel()
				return nil, errors.Join(wtErr, wsErr)
			}
		}
	}
}

// dialWebSocket runs a session to route's service through the relay's
// WebSocket, with Noise to key, asking for url's path.
func dialWebSocket(ctx context.Context, rawURL string, opts Options, route string, key *ecdh.PublicKey) (*Session, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	relay, err := url.Parse(opts.RelayURL)
	if err != nil || relay.Scheme != "https" || relay.Host == "" {
		return nil, errors.New("browser: RelayURL must be an https:// origin")
	}
	label := route
	if opts.Admission {
		a, err := fetchTicket(ctx, opts, rawURL)
		if err != nil {
			return nil, err
		}
		label = a.ticket
	}
	ws, err := openWebSocket(ctx, "wss://"+relay.Host+"/v1/sessions/"+label)
	if err != nil {
		return nil, err
	}
	s, err := session.Dial(ctx, ws, route, key, target.RequestURI())
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	return &Session{sess: s, done: s.Done()}, nil
}

// admission is what a ticket request brings: the ticket, and the route's
// statement and a clearance when the relay sent them.
type admission struct {
	ticket               string
	statement, clearance []byte
}

// fetchTicket asks the relay for an admission ticket to url's route through
// client.mjs, with opts's pass if it has one.
func fetchTicket(ctx context.Context, opts Options, url string) (admission, error) {
	fetch := js.Global().Get("vagusTicket")
	if fetch.Type() != js.TypeFunction {
		return admission{}, errNotInstalled
	}
	var a admission
	controller := js.Global().Get("AbortController").New()
	o := js.Global().Get("Object").New()
	o.Set("signal", controller.Get("signal"))
	if opts.Pass != nil {
		if opts.SignAdmission == nil {
			return admission{}, errors.New("browser: a Pass needs SignAdmission")
		}
		sign := asyncFunc(func(arg js.Value) (js.Value, error) {
			msg := make([]byte, arg.Length())
			js.CopyBytesToGo(msg, arg)
			sig, err := opts.SignAdmission(msg)
			if err != nil {
				return js.Undefined(), err
			}
			return bytesToJS(sig), nil
		})
		defer sign.Release()
		o.Set("pass", bytesToJS(opts.Pass))
		o.Set("signAdmission", sign)
	}
	if opts.ClearanceKey != nil {
		o.Set("clearanceKey", bytesToJS(opts.ClearanceKey))
		// client.mjs calls it before the ticket's promise settles.
		on := js.FuncOf(func(_ js.Value, args []js.Value) any {
			a.clearance = make([]byte, args[0].Length())
			js.CopyBytesToGo(a.clearance, args[0])
			if opts.OnClearance != nil {
				go opts.OnClearance(append([]byte(nil), a.clearance...))
			}
			return nil
		})
		defer on.Release()
		o.Set("onClearance", on)
	}
	select {
	case r := <-observe(fetch.Invoke(opts.RelayURL, url, o)):
		if r.err != nil {
			return admission{}, r.err
		}
		if st := r.value.Get("statement"); st.Type() == js.TypeObject {
			a.statement = make([]byte, st.Length())
			js.CopyBytesToGo(a.statement, st)
		}
		a.ticket = r.value.Get("ticket").String()
		return a, nil
	case <-ctx.Done():
		controller.Call("abort")
		return admission{}, ctx.Err()
	}
}

// dialWebTransport opens the WebTransport session, pinned to hashes or, with
// none, trusting the relay's operator, with ticket when it has one.
func dialWebTransport(ctx context.Context, url string, opts Options, hashes [][32]byte, ticket string) (*Session, error) {
	dial := js.Global().Get("vagusDial")
	controller := js.Global().Get("AbortController").New()
	o := js.Global().Get("Object").New()
	o.Set("signal", controller.Get("signal"))
	if opts.RouteID != "" {
		o.Set("routeID", opts.RouteID)
	}
	if opts.RelayURL != "" {
		o.Set("relayURL", opts.RelayURL)
	}
	if ticket != "" {
		o.Set("ticket", ticket)
		o.Set("admission", false)
	} else {
		o.Set("admission", opts.Admission)
	}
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
		done := make(chan struct{})
		s := &Session{transport: r.value, done: done}
		closed := observe(r.value.Get("closed"))
		go func() { <-closed; close(done) }()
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
func routeOf(rawURL string) (string, error) {
	u, err := httpsURL(rawURL)
	if err != nil {
		return "", err
	}
	route, _, _ := strings.Cut(u.Hostname(), ".")
	if !isRouteID(route) {
		return "", errors.New("browser: the URL's first label is not a route ID")
	}
	return route, nil
}

// httpsURL parses an https:// URL without user info.
func httpsURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, errors.New("browser: expected an https:// URL")
	}
	return u, nil
}

// isRouteID reports whether s is a route ID: 52 characters of lowercase,
// unpadded base32.
func isRouteID(s string) bool {
	return len(s) == 52 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

// OpenStream opens an independent, ordered bidirectional byte stream.
func (s *Session) OpenStream() (*Stream, error) {
	if s.sess != nil {
		st, err := s.sess.OpenStream(context.Background())
		if err != nil {
			return nil, err
		}
		return &Stream{inner: st}, nil
	}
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
	if s.sess != nil {
		return s.sess.Close()
	}
	s.transport.Call("close")
	return nil
}

// asyncFunc is fn as a JavaScript function that returns a promise, run on a
// goroutine of its own so it may wait on other promises.
func asyncFunc(fn func(js.Value) (js.Value, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		arg := js.Undefined()
		if len(args) > 0 {
			arg = args[0]
		}
		executor := js.FuncOf(func(_ js.Value, settle []js.Value) any {
			resolve, reject := settle[0], settle[1]
			go func() {
				v, err := fn(arg)
				if err != nil {
					reject.Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				resolve.Invoke(v)
			}()
			return nil
		})
		// The Promise constructor runs the executor before it returns.
		defer executor.Release()
		return js.Global().Get("Promise").New(executor)
	})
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
