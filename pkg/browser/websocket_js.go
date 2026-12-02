//go:build js && wasm

package browser

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"syscall/js"

	"neuroplast.io/vagus/pkg/session"
)

// maxQueued bounds the bytes a WebSocket holds for the session to read. An
// honest service sends no more than the session's credit allows, a mebibyte
// and its frames, so a relay that floods the page past this is cut off.
const maxQueued = 2 << 20

// webSocket is a browser WebSocket as a byte stream: what a session runs on
// when WebTransport can't connect.
type webSocket struct {
	ws    js.Value
	funcs []js.Func

	mu       sync.Mutex
	buf      []byte
	off      int
	err      error // why it closed, once it has
	readable chan struct{}
}

var errWebSocketClosed = errors.New("browser: the relay closed the WebSocket")

var _ session.Aborter = (*webSocket)(nil)

// openWebSocket opens url and waits until it is open.
func openWebSocket(ctx context.Context, url string) (*webSocket, error) {
	ctor := js.Global().Get("WebSocket")
	if ctor.Type() != js.TypeFunction {
		return nil, errors.New("browser: this browser has no WebSocket")
	}
	w := &webSocket{ws: ctor.New(url), readable: make(chan struct{}, 1)}
	w.ws.Set("binaryType", "arraybuffer")
	opened := make(chan error, 1)
	on := func(event string, f func(js.Value)) {
		fn := js.FuncOf(func(_ js.Value, args []js.Value) any { f(args[0]); return nil })
		w.funcs = append(w.funcs, fn)
		w.ws.Set("on"+event, fn)
	}
	on("open", func(js.Value) {
		select {
		case opened <- nil:
		default:
		}
	})
	arrayBuffer := js.Global().Get("ArrayBuffer")
	on("message", func(e js.Value) {
		w.mu.Lock()
		if w.err == nil {
			// Browsers close only with 1000 or 3000–4999.
			if !e.Get("data").InstanceOf(arrayBuffer) {
				w.err = errors.New("browser: the relay sent a text message")
				w.ws.Call("close", 4002)
			} else if data := js.Global().Get("Uint8Array").New(e.Get("data")); len(w.buf)-w.off+data.Length() > maxQueued {
				w.err = errors.New("browser: the relay sent past the session's credit")
				w.ws.Call("close", 4008)
			} else {
				// What the session has read goes once it is half the buffer,
				// so a reader that keeps a few bytes back doesn't hold the
				// whole session's.
				if w.off > 0 && w.off >= len(w.buf)/2 {
					w.buf = w.buf[:copy(w.buf, w.buf[w.off:])]
					w.off = 0
				}
				n, k := len(w.buf), data.Length()
				w.buf = slices.Grow(w.buf, k)[:n+k]
				js.CopyBytesToGo(w.buf[n:], data)
			}
		}
		w.mu.Unlock()
		w.signal()
	})
	on("close", func(e js.Value) {
		w.mu.Lock()
		if w.err == nil {
			w.err = errWebSocketClosed
			if e.Get("code").Int() == 1000 {
				w.err = io.EOF
			}
		}
		w.mu.Unlock()
		select {
		case opened <- errWebSocketClosed:
		default:
		}
		w.signal()
		for _, f := range w.funcs {
			f.Release()
		}
	})
	select {
	case err := <-opened:
		if err != nil {
			return nil, err
		}
		return w, nil
	case <-ctx.Done():
		w.ws.Call("close")
		return nil, ctx.Err()
	}
}

func (w *webSocket) signal() {
	select {
	case w.readable <- struct{}{}:
	default:
	}
}

func (w *webSocket) Read(p []byte) (int, error) {
	for {
		w.mu.Lock()
		if w.off < len(w.buf) {
			n := copy(p, w.buf[w.off:])
			w.off += n
			w.mu.Unlock()
			return n, nil
		}
		err := w.err
		w.mu.Unlock()
		if err != nil {
			return 0, err
		}
		<-w.readable
	}
}

func (w *webSocket) Write(p []byte) (int, error) {
	w.mu.Lock()
	err := w.err
	w.mu.Unlock()
	// A closing WebSocket drops what it is sent without a word.
	if err != nil || w.ws.Get("readyState").Int() != 1 {
		return 0, errWebSocketClosed
	}
	w.ws.Call("send", bytesToJS(p))
	return len(p), nil
}

// Close closes the WebSocket normally, and Abort without a code, which the
// relay passes on as a reset. Either ends a Read now, not when the browser's
// close handshake does.
func (w *webSocket) Close() error {
	w.end(1000)
	return nil
}

func (w *webSocket) Abort() { w.end(0) }

func (w *webSocket) end(code int) {
	w.mu.Lock()
	if w.err == nil {
		w.err = net.ErrClosed
	}
	w.mu.Unlock()
	if code != 0 {
		w.ws.Call("close", code)
	} else {
		w.ws.Call("close")
	}
	w.signal()
}
