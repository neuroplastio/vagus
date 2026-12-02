// Package handoff passes a route from one native peer to another through a
// short-lived invitation. A route is whatever the peers dial each other with,
// such as an address or a connection string; only the issuer and the
// recipient ever see it. The HTTPS service releases a key and nothing else.
package handoff

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	Path     = "/v1/handoffs"
	lifetime = 5 * time.Minute
	keySize  = 32
	// NewGCMWithRandomNonce includes a 12-byte nonce and a 16-byte tag.
	ticketSize = 8 + keySize + 28
	maxRoute   = 1024
)

func aead(key []byte) (cipher.AEAD, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(c)
}

// Server keeps a per-process wrapping key. Restarting invalidates offers.
type Server struct {
	seal cipher.AEAD
	now  func() time.Time
}

func NewServer() (*Server, error) {
	key := make([]byte, keySize)
	rand.Read(key)
	seal, err := aead(key)
	if err != nil {
		return nil, err
	}
	return &Server{seal: seal, now: time.Now}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("Origin") != "" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ticketSize))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	switch len(body) {
	case 0:
		key := make([]byte, keySize)
		rand.Read(key)
		payload := binary.BigEndian.AppendUint64(nil, uint64(s.now().Add(lifetime).Unix()))
		ticket := s.seal.Seal(nil, nil, append(payload, key...), []byte(Path))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(append(ticket, key...))
	case ticketSize:
		p, err := s.seal.Open(nil, nil, body, []byte(Path))
		if err != nil || s.now().Unix() >= int64(binary.BigEndian.Uint64(p[:8])) {
			w.WriteHeader(http.StatusGone)
			return
		}
		_, _ = w.Write(p[8:])
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func service(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("expected an HTTPS relay origin")
	}
	u.Path = Path
	return u, nil
}
func exchange(ctx context.Context, h *http.Client, u *url.URL, b []byte, status, size int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if h == nil {
		h = http.DefaultClient
	}
	client := *h
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != status {
		return nil, fmt.Errorf("handoff service returned HTTP %d", res.StatusCode)
	}
	out, err := io.ReadAll(io.LimitReader(res.Body, int64(size+1)))
	if err != nil || len(out) != size {
		return nil, errors.New("invalid handoff response")
	}
	return out, nil
}

// validRoute accepts 1 to maxRoute printable ASCII characters without spaces,
// so a route passes unchanged through a shell, a terminal and a URL fragment.
func validRoute(s string) bool {
	if s == "" || len(s) > maxRoute {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

var errRoute = fmt.Errorf("a route is 1 to %d printable ASCII characters without spaces", maxRoute)

// Offer seals route into a five-minute invitation URL at origin, the trusted
// HTTPS origin of a handoff service. A nil client uses http.DefaultClient.
func Offer(ctx context.Context, h *http.Client, origin, route string) (string, error) {
	if !validRoute(route) {
		return "", errRoute
	}
	u, err := service(origin)
	if err != nil {
		return "", err
	}
	response, err := exchange(ctx, h, u, nil, http.StatusCreated, ticketSize+keySize)
	if err != nil {
		return "", err
	}
	ticket := response[:ticketSize]
	box, err := aead(response[ticketSize:])
	if err != nil {
		return "", err
	}
	ciphertext := box.Seal(nil, nil, []byte(route), ticket)
	u.Fragment = base64.RawURLEncoding.EncodeToString(append(bytes.Clone(ticket), ciphertext...))
	return u.String(), nil
}

// Resolve redeems an invitation at its expected HTTPS origin and returns the
// route it seals. It does not dial or authorize the peer: the caller checks
// the route is one it knows how to dial.
func Resolve(ctx context.Context, h *http.Client, origin, offer string) (string, error) {
	u, err := service(origin)
	if err != nil {
		return "", err
	}
	// Compare with a separately configured origin before sending any request.
	base, fragment, ok := strings.Cut(offer, "#")
	if !ok || base != u.String() || len(fragment) > base64.RawURLEncoding.EncodedLen(ticketSize+maxRoute+28) {
		return "", errors.New("invalid handoff URL for this relay")
	}
	blob, err := base64.RawURLEncoding.Strict().DecodeString(fragment)
	if err != nil || len(blob) <= ticketSize+28 {
		return "", errors.New("invalid handoff fragment")
	}
	ticket := blob[:ticketSize]
	key, err := exchange(ctx, h, u, ticket, http.StatusOK, keySize)
	if err != nil {
		return "", err
	}
	box, err := aead(key)
	if err != nil {
		return "", err
	}
	route, err := box.Open(nil, nil, blob[ticketSize:], ticket)
	if err != nil || !validRoute(string(route)) {
		return "", errors.New("invalid sealed route")
	}
	return string(route), nil
}
