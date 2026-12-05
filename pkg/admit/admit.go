// Package admit gets a program a ticket to a route at a vagus relay that
// admits browsers. A route's pass authorizes the request, which carries no
// Origin; the ticket then admits one QUIC connection with any ALPN.
package admit

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

const (
	// Path is where a relay takes admissions, followed by the route ID.
	Path = "/v1/routes/"
	// ContentType marks a request body signed under a pass.
	ContentType = "application/vnd.vagus.admission+msgpack"

	statementHeader = "Vagus-Statement"
	labelSize       = 32
	// A relay whose clock is further off than this gets one more request,
	// signed at its own time.
	maxSkew = time.Minute
)

// ErrNotOffered means the relay admits pages only: it predates admission
// for programs.
var ErrNotOffered = errors.New("admit: the relay admits no programs")

// Request asks for one ticket.
type Request struct {
	// Relay is the relay's HTTPS origin, such as https://relay.example.com.
	Relay string
	// Host is the route's name at the relay: its route ID, a dot and the
	// relay's routing domain.
	Host string
	// Pass is the route's pass for the key Sign signs with.
	Pass []byte
	// Sign signs a message with the pass's client key (Ed25519).
	Sign func(message []byte) ([]byte, error)
	// At is the time to sign the request at: now, by the caller's clock.
	At time.Time
}

// Ticket admits one QUIC connection from the address that asked for it,
// for 30 seconds.
type Ticket struct {
	// ServerName is the name to dial the relay with: the ticket's label,
	// a dot and Host.
	ServerName string
	// Statement is the route's statement as the relay holds it, not yet
	// verified; nil when the relay holds none.
	Statement []byte
}

// RefusedError is a relay's refusal.
type RefusedError struct {
	// Status is the HTTP status: 401 for a pass the relay didn't take,
	// 404 for a route not attached there (or a relay that admits no one
	// and so routes without tickets), 429 or 503 to wait RetryAfter.
	Status     int
	RetryAfter time.Duration
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("admit: the relay refused the admission (HTTP %d)", e.Status)
}

// Fetch asks r.Relay for a ticket to r.Host. A relay that admits pages only
// answers [ErrNotOffered]; any other refusal is a [*RefusedError].
func Fetch(ctx context.Context, client *http.Client, r Request) (Ticket, error) {
	endpoint, err := check(r)
	if err != nil {
		return Ticket{}, err
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t, date, err := post(ctx, &c, endpoint, r, r.At)
	if refused, ok := errors.AsType[*RefusedError](err); ok && refused.Status == http.StatusUnauthorized && !date.IsZero() && date.Sub(r.At).Abs() > maxSkew {
		t, _, err = post(ctx, &c, endpoint, r, date)
	}
	if err != nil {
		return Ticket{}, err
	}
	t.ServerName += "." + strings.ToLower(r.Host)
	return t, nil
}

func check(r Request) (string, error) {
	u, err := url.Parse(r.Relay)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("admit: Relay is an HTTPS origin")
	}
	route, _, _ := strings.Cut(strings.ToLower(r.Host), ".")
	if !isRouteID(route) || len(r.Host) == len(route) {
		return "", errors.New("admit: Host is a route ID followed by the relay's domain")
	}
	if len(r.Pass) == 0 || len(r.Pass) > pin.MaxPass || r.Sign == nil {
		return "", fmt.Errorf("admit: a pass of 1 to %d bytes, with Sign, is required", pin.MaxPass)
	}
	return "https://" + u.Host + Path + route, nil
}

func post(ctx context.Context, c *http.Client, endpoint string, r Request, at time.Time) (Ticket, time.Time, error) {
	body, err := pin.SignAdmission(r.Pass, r.Host, at, r.Sign)
	if err != nil {
		return Ticket{}, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Ticket{}, time.Time{}, err
	}
	req.Header.Set("Content-Type", ContentType)
	res, err := c.Do(req)
	if err != nil {
		return Ticket{}, time.Time{}, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		_ = res.Body.Close()
	}()
	date, _ := http.ParseTime(res.Header.Get("Date"))
	switch res.StatusCode {
	case http.StatusCreated:
	case http.StatusForbidden:
		return Ticket{}, date, ErrNotOffered
	default:
		refused := &RefusedError{Status: res.StatusCode}
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
			refused.RetryAfter = time.Duration(s) * time.Second
		}
		return Ticket{}, date, refused
	}
	label, err := io.ReadAll(io.LimitReader(res.Body, labelSize+1))
	if err != nil {
		return Ticket{}, date, err
	}
	if !isLabel(label) {
		return Ticket{}, date, errors.New("admit: the relay answered no ticket")
	}
	return Ticket{ServerName: string(label), Statement: statement(res.Header.Get(statementHeader))}, date, nil
}

func statement(encoded string) []byte {
	if encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(pin.MaxStatement) {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil
	}
	return b
}

func isLabel(b []byte) bool {
	if len(b) != labelSize {
		return false
	}
	for _, c := range b {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isRouteID(s string) bool {
	if len(s) != 52 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
