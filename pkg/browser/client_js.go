//go:build js && wasm

// Package browser connects a browser Wasm client to a vagus service over WebTransport or WebSocket.
package browser

import (
	"bytes"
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

type Transport string

const (
	TransportWebTransport Transport = "webtransport"
	TransportWebSocket    Transport = "websocket"

	fallbackAfter = 1500 * time.Millisecond
)

type Session struct {
	transport js.Value
	sess      *session.Session
	done      <-chan struct{}
}

func (s *Session) Transport() Transport {
	if s.sess != nil {
		return TransportWebSocket
	}
	return TransportWebTransport
}

var (
	ErrNoStatement    = errors.New("browser: no statement for this route")
	ErrNoWebTransport = errors.New("browser: this browser has no WebTransport")
	ErrNoHashPinning  = errors.New("browser: this browser's WebTransport can't pin a certificate")
	errNotInstalled   = errors.New("browser: call install() from web/client.mjs before starting Wasm")

	refusals = map[string]error{
		"no-statement":    ErrNoStatement,
		"wrong-route":     pin.ErrWrongRoute,
		"no-valid-leaf":   pin.ErrNoValidLeaf,
		"no-webtransport": ErrNoWebTransport,
		"no-hash-pinning": ErrNoHashPinning,
	}
)

type Options struct {
	RouteID            string
	RelayURL           string
	Admission          bool
	Pass               []byte
	SignAdmission      func(message []byte) ([]byte, error)
	ClearanceKey       ed25519.PublicKey
	OnClearance        func(clearance []byte)
	Statement          []byte
	CertificateHashes  [][32]byte
	TrustRelayOperator bool
	Now                time.Time
	WebTransportOnly   bool
}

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

func (s *Session) Done() <-chan struct{} { return s.done }

func Dial(ctx context.Context, rawURL string, opts Options) (*Session, error) {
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
		if _, err := httpsURL(rawURL); err != nil {
			return nil, err
		}
	}
	var ticket string
	var admitted []byte
	if opts.Admission {
		a, err := fetchTicket(ctx, opts, rawURL)
		if err != nil {
			return nil, err
		}
		ticket, admitted = a.ticket, a.statement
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
			if route, err = routeOf(rawURL); err != nil {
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
		return dialWebTransport(ctx, rawURL, opts, hashes, ticket)
	}
	return race(ctx,
		func(ctx context.Context) (*Session, error) {
			return dialWebTransport(ctx, rawURL, opts, hashes, ticket)
		},
		func(ctx context.Context) (*Session, error) { return dialWebSocket(ctx, rawURL, opts, route, noiseKey) })
}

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

type admission struct {
	ticket               string
	statement, clearance []byte
}

func fetchTicket(ctx context.Context, opts Options, rawURL string) (admission, error) {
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
		on := js.FuncOf(func(_ js.Value, args []js.Value) any {
			a.clearance = make([]byte, args[0].Length())
			js.CopyBytesToGo(a.clearance, args[0])
			if opts.OnClearance != nil {
				go opts.OnClearance(bytes.Clone(a.clearance))
			}
			return nil
		})
		defer on.Release()
		o.Set("onClearance", on)
	}
	select {
	case r := <-observe(fetch.Invoke(opts.RelayURL, rawURL, o)):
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

func dialWebTransport(ctx context.Context, rawURL string, opts Options, hashes [][32]byte, ticket string) (*Session, error) {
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

	ready := observe(dial.Invoke(rawURL, o))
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
		if r := <-ready; r.err == nil {
			r.value.Call("close")
		}
		return nil, ctx.Err()
	}
}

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

func httpsURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, errors.New("browser: expected an https:// URL")
	}
	return u, nil
}

func isRouteID(s string) bool {
	return len(s) == 52 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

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

func (s *Session) Close() error {
	if s.sess != nil {
		return s.sess.Close()
	}
	s.transport.Call("close")
	return nil
}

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
