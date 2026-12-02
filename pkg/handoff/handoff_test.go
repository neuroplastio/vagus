package handoff

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNativeRoundTrip(t *testing.T) {
	server, err := NewServer()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	server.now = func() time.Time { return start }
	// Observe only the sizes: neither request may carry a route or ciphertext.
	sizes := make(chan int64, 4)
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sizes <- r.ContentLength; server.ServeHTTP(w, r) }))
	defer h.Close()
	route := "tc:YWJj"
	offer, err := Offer(context.Background(), h.Client(), h.URL, route)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(offer, route) {
		t.Fatal("plaintext route in invitation")
	}
	got, err := Resolve(context.Background(), h.Client(), h.URL, offer)
	if err != nil || got != route {
		t.Fatalf("round trip: %v", err)
	}
	if <-sizes != 0 || <-sizes != ticketSize {
		t.Fatal("unexpected request size")
	}
	if _, err := Resolve(context.Background(), h.Client(), "https://other.invalid", offer); err == nil {
		t.Fatal("accepted other issuer")
	}
	expired := *server
	expired.now = func() time.Time { return start.Add(lifetime) }
	_, frag, _ := strings.Cut(offer, "#")
	blob, err := base64.RawURLEncoding.DecodeString(frag)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", Path, bytes.NewReader(blob[:ticketSize]))
	req.Header.Set("Content-Type", "application/octet-stream")
	rec := httptest.NewRecorder()
	expired.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatal(rec.Code)
	}
}

func TestRouteShape(t *testing.T) {
	for _, r := range []string{"", "a b", "a\nb", "caf\u00e9", strings.Repeat("a", maxRoute+1)} {
		if validRoute(r) {
			t.Errorf("accepted %q", r)
		}
	}
	for _, r := range []string{"x", "tc:YWJj", "[::1]:4433", strings.Repeat("~", maxRoute)} {
		if !validRoute(r) {
			t.Errorf("refused %q", r)
		}
	}
}
