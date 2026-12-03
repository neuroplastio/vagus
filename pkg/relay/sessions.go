package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

// SessionPath is where the relay's HTTPS listener takes a browser's
// WebSocket for a route whose connector accepts sessions: SessionPath +
// <ticket> when the relay requires admission, else SessionPath + <route ID>.
// The relay carries the WebSocket's bytes to the connector unread: the page
// and the service run Noise inside it (package session).
const SessionPath = "/v1/sessions/"

const (
	// sessionsPerMinute is each source's allowance of session attempts.
	sessionsPerMinute = 60
	// The sessions the relay carries at once: in all, from one source (an
	// IPv4 address or IPv6 /64), and to one connector.
	defaultSessions      = 4096
	maxSessionsPerSource = 16
	// maxSessionMessage bounds a WebSocket message from a page: a Noise
	// message and its length, with room to spare.
	maxSessionMessage = 128 << 10
	// sessionBuffer is a session's copy buffer, taken from a pool only
	// while bytes move. sessionWait is what each session holds while it
	// waits for the connector's next bytes.
	sessionBuffer = 32 << 10
	sessionWait   = 2 << 10
	// sessionIdle ends a session that carried nothing either way for this
	// long. Each end of a live session writes at least every 30 seconds.
	sessionIdle = 2 * time.Minute
)

func isTicketLabel(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range 32 {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// serveSession carries a page's WebSocket to the connector, as a stream of
// the connector's link.
func (r *router) serveSession(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	label := strings.TrimPrefix(req.URL.Path, SessionPath)
	origins := req.Header.Values("Origin")
	addr, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil || len(origins) > 1 || (len(origins) == 1 && len(origins[0]) > protocol.MaxOrigin) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var origin string
	if len(origins) == 1 {
		origin = origins[0]
	}
	ip := addr.Addr().Unmap()
	source := sourceBucket(ip)
	if r.issuer != nil && !r.issuer.origins[origin] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if (r.issuer != nil && !isTicketLabel(label)) || (r.issuer == nil && !isEndpointLabel(label)) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// A request that can't become a WebSocket spends no ticket and opens
	// nothing at the connector.
	if req.Method != http.MethodGet || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}
	r.mu.Lock()
	if r.isOverloaded() {
		r.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !r.sessionRate.allowAttempt(ip, time.Now()) {
		r.refused.Source++
		r.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var target *connector
	if r.issuer != nil {
		target = r.issuer.consume(label, ip, time.Now())
	} else {
		target = r.endpoints[label]
	}
	status := 0
	switch {
	case target == nil || !target.sessions:
		status = http.StatusNotFound
	case r.sessions >= r.limits.Sessions:
		r.refused.Sessions++
		status = http.StatusTooManyRequests
	case !r.unlimitedSources && r.sessionsBy[source] >= maxSessionsPerSource:
		r.refused.Source++
		status = http.StatusTooManyRequests
	case target.carried >= protocol.MaxSessions:
		r.refused.ConnectorSessions++
		status = http.StatusTooManyRequests
	default:
		r.sessions++
		r.sessionsBy[source]++
		target.carried++
	}
	r.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	defer func() {
		r.mu.Lock()
		r.sessions--
		if r.sessionsBy[source]--; r.sessionsBy[source] == 0 {
			delete(r.sessionsBy, source)
		}
		target.carried--
		r.mu.Unlock()
	}()
	ctx := req.Context()
	open, cancel := context.WithTimeout(ctx, 5*time.Second)
	s, err := protocol.OpenSession(open, target.conn, origin)
	cancel()
	if err != nil {
		slog.Debug("open session stream", "error", withoutAddresses(err))
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// The server's deadlines are for requests; a session lasts as long as
	// its ends keep it.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	// The Origin was checked above, against the admission's origins, or is
	// the connector's to check. Browsers open WebSockets over HTTP/1.1 here:
	// Go's HTTP/2 server doesn't offer extended CONNECT unless GODEBUG
	// http2xconnect=1 asks it to, and this library can't take one.
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		s.CancelRead(0)
		s.CancelWrite(0)
		return
	}
	ws.SetReadLimit(maxSessionMessage)
	carry(ctx, ws, s, target.conn.Context())
}

// carry copies the page's WebSocket messages to s and s's bytes to the page,
// until either end closes, link ends, or nothing moves for sessionIdle.
func carry(ctx context.Context, ws *websocket.Conn, s *quic.Stream, link context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(link, cancel)
	defer stop()
	var active atomic.Int64
	moved := func() { active.Store(time.Now().UnixNano()) }
	moved()
	var idle *time.Timer
	idle = time.AfterFunc(sessionIdle, func() {
		if ctx.Err() != nil {
			return
		}
		if rest := sessionIdle - time.Since(time.Unix(0, active.Load())); rest > 0 {
			idle.Reset(rest)
			return
		}
		cancel()
	})
	defer idle.Stop()
	up := make(chan error, 1)
	go func() {
		for {
			typ, msg, err := ws.Reader(ctx)
			if err == nil && typ != websocket.MessageBinary {
				err = errors.New("a text message")
			}
			if err == nil {
				moved()
				b := sessionBufs.Get().(*[]byte)
				_, err = io.CopyBuffer(s, msg, *b)
				sessionBufs.Put(b)
			}
			if err != nil {
				up <- err
				return
			}
		}
	}()
	downErr := make(chan error, 1)
	go func() {
		downErr <- forward(s, func(b []byte) error {
			moved()
			return ws.Write(ctx, websocket.MessageBinary, b)
		})
	}()
	select {
	case err := <-up:
		var reset *quic.StreamError
		if errors.As(err, &reset) && reset.Remote {
			// The connector reset the stream while the page wrote to it.
			_ = ws.Close(websocket.StatusTryAgainLater, "")
			_ = ws.CloseNow()
			s.CancelRead(0)
			cancel()
			ended(<-downErr)
			break
		}
		// The page closed or failed: the connector's session ends with it.
		if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
			_ = s.Close()
		} else {
			s.CancelWrite(0)
		}
		s.CancelRead(0)
		cancel()
		ended(<-downErr)
		_ = ws.CloseNow()
	case err := <-downErr:
		// The connector closed or reset the stream, or its link ended.
		var reset *quic.StreamError
		if errors.Is(err, io.EOF) {
			_ = ws.Close(websocket.StatusNormalClosure, "")
		} else if errors.As(err, &reset) {
			_ = ws.Close(websocket.StatusTryAgainLater, "")
		} else {
			_ = ws.Close(websocket.StatusGoingAway, "")
		}
		_ = ws.CloseNow()
		s.CancelRead(0)
		s.CancelWrite(0)
		cancel()
		ended(<-up)
	}
}

var sessionBufs = sync.Pool{
	New: func() any {
		b := make([]byte, sessionBuffer)
		return &b
	},
}

// forward writes what r reads, each read as one write, until either fails.
// It waits for r's next bytes in a small buffer of its own and takes a
// pooled one only when that fills, so an idle session holds sessionWait
// bytes rather than sessionBuffer. A read returns what has arrived without
// waiting for more, so the pooled read after a full small one usually
// returns at once; it waits, holding the pooled buffer, only when the
// small read took exactly what had arrived.
func forward(r io.Reader, write func([]byte) error) error {
	wait := make([]byte, sessionWait)
	for {
		n, err := r.Read(wait)
		if n == len(wait) && err == nil {
			b := sessionBufs.Get().(*[]byte)
			buf := *b
			copy(buf, wait)
			var m int
			m, err = r.Read(buf[n:])
			if werr := write(buf[:n+m]); werr != nil {
				sessionBufs.Put(b)
				return werr
			}
			sessionBufs.Put(b)
		} else if n > 0 {
			if werr := write(wait[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
	}
}

// ended notes why the side of a session that didn't end it first stopped.
func ended(err error) {
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Debug("session copy ended", "error", withoutAddresses(err))
	}
}
