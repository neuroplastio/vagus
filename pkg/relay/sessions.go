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

const SessionPath = "/v1/sessions/"

const (
	sessionsPerMinute    = 60
	defaultSessions      = 4096
	maxSessionsPerSource = 16
	maxSessionMessage    = 128 << 10
	sessionBuffer        = 32 << 10
	sessionWait          = 2 << 10
	sessionIdle          = 2 * time.Minute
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
	var active *atomic.Int64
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
		active = new(atomic.Int64)
		active.Store(time.Now().UnixNano())
		r.sessions++
		r.sessionsBy[source]++
		r.activeSessions[active] = struct{}{}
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
		r.sessionsBy[source]--
		if r.sessionsBy[source] == 0 {
			delete(r.sessionsBy, source)
		}
		delete(r.activeSessions, active)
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
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		s.CancelRead(0)
		s.CancelWrite(0)
		return
	}
	ws.SetReadLimit(maxSessionMessage)
	carry(ctx, ws, s, target.conn, active)
}

func carry(ctx context.Context, ws *websocket.Conn, s *quic.Stream, conn *quic.Conn, active *atomic.Int64) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(conn.Context(), cancel)
	defer stop()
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
		if reset, ok := errors.AsType[*quic.StreamError](err); ok && reset.Remote {
			_ = ws.Close(websocket.StatusTryAgainLater, "")
			_ = ws.CloseNow()
			s.CancelRead(0)
			cancel()
			ended(<-downErr)
			break
		}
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
		if errors.Is(err, io.EOF) {
			_ = ws.Close(websocket.StatusNormalClosure, "")
		} else if _, ok := errors.AsType[*quic.StreamError](err); ok {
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

func ended(err error) {
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Debug("session copy ended", "error", withoutAddresses(err))
	}
}
