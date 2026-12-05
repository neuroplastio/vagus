package admit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

type fixture struct {
	host string
	pass []byte
	sign func([]byte) ([]byte, error)
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	routePub, routeKey, _ := ed25519.GenerateKey(rand.Reader)
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	pass, err := pin.SignPass(routeKey, clientPub, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return fixture{
		host: pin.RouteID(routePub) + ".relay.test",
		pass: pass,
		sign: func(m []byte) ([]byte, error) { return ed25519.Sign(clientKey, m), nil },
	}
}

func (f fixture) request(relay string, at time.Time) Request {
	return Request{Relay: relay, Host: f.host, Pass: f.pass, Sign: f.sign, At: at}
}

const label = "0123456789abcdef0123456789abcdef"

// The request is a program's: no Origin and no Fetch metadata, a body the
// relay's own check takes, at the route's path.
func TestFetch(t *testing.T) {
	f := newFixture(t)
	statement := []byte("a statement")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, _, _ := strings.Cut(f.host, ".")
		if r.Method != http.MethodPost || r.URL.Path != Path+route || r.Header.Get("Content-Type") != ContentType {
			t.Errorf("%s %s, %s", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Mode") != "" {
			t.Error("a program's request carried a page's headers")
		}
		body, _ := io.ReadAll(r.Body)
		if _, _, err := pin.VerifyAdmission(body, f.host, time.Now()); err != nil {
			t.Errorf("the relay's check: %v", err)
		}
		w.Header().Set("Vagus-Statement", base64.StdEncoding.EncodeToString(statement))
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, label)
	}))
	defer s.Close()
	got, err := Fetch(t.Context(), s.Client(), f.request(s.URL, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerName != label+"."+f.host || !bytes.Equal(got.Statement, statement) {
		t.Fatalf("%+v", got)
	}
}

// A relay from before programs were admitted refuses a request without an
// Origin with 403, as its ServeHTTP did: Fetch says it isn't offered.
func TestRelayWithoutProgramAdmission(t *testing.T) {
	f := newFixture(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Origin")
		if len(r.Header.Values("Origin")) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		t.Error("the request carried an Origin")
	}))
	defer s.Close()
	if _, err := Fetch(t.Context(), s.Client(), f.request(s.URL, time.Now())); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("got %v", err)
	}
}

// A refused request signed at a time the relay's clock calls too far off is
// signed again at the relay's time, once.
func TestSkewedClock(t *testing.T) {
	f := newFixture(t)
	relayNow := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	requests := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Date", relayNow.UTC().Format(http.TimeFormat))
		if _, _, err := pin.VerifyAdmission(body, f.host, relayNow); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, label)
	}))
	defer s.Close()
	if _, err := Fetch(t.Context(), s.Client(), f.request(s.URL, time.Now())); err != nil || requests != 2 {
		t.Fatalf("%d requests, %v", requests, err)
	}
	// With the clocks agreeing, a refused pass is refused: one request.
	requests = 0
	other := newFixture(t)
	other.host = f.host
	_, err := Fetch(t.Context(), s.Client(), other.request(s.URL, relayNow))
	if refused, ok := errors.AsType[*RefusedError](err); !ok || refused.Status != http.StatusUnauthorized || requests != 1 {
		t.Fatalf("%d requests, %v", requests, err)
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	for name, tt := range map[string]struct {
		answer func(w http.ResponseWriter)
		status int
		wait   time.Duration
	}{
		"busy": {func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}, http.StatusTooManyRequests, time.Minute},
		"no route": {func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, http.StatusNotFound, 0},
		"a redirect": {func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(http.StatusFound)
		}, http.StatusFound, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tt.answer(w) }))
			defer s.Close()
			_, err := Fetch(t.Context(), s.Client(), f.request(s.URL, time.Now()))
			if refused, ok := errors.AsType[*RefusedError](err); !ok || refused.Status != tt.status || refused.RetryAfter != tt.wait {
				t.Fatalf("got %v", err)
			}
		})
	}
	for name, body := range map[string]string{"no ticket": "", "not a ticket": strings.ToUpper(label), "a long one": label + "0"} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, body)
			}))
			defer s.Close()
			if _, err := Fetch(t.Context(), s.Client(), f.request(s.URL, time.Now())); err == nil {
				t.Fatal("took a malformed ticket")
			}
		})
	}
}

func TestInvalidRequests(t *testing.T) {
	f := newFixture(t)
	good := f.request("https://relay.test", time.Now())
	for name, edit := range map[string]func(*Request){
		"plain HTTP":      func(r *Request) { r.Relay = "http://relay.test" },
		"a path":          func(r *Request) { r.Relay = "https://relay.test/v1" },
		"credentials":     func(r *Request) { r.Relay = "https://u:p@relay.test" },
		"no domain":       func(r *Request) { r.Host, _, _ = strings.Cut(r.Host, ".") },
		"not a route":     func(r *Request) { r.Host = "example.relay.test" },
		"no pass":         func(r *Request) { r.Pass = nil },
		"an oversize one": func(r *Request) { r.Pass = make([]byte, pin.MaxPass+1) },
		"no signer":       func(r *Request) { r.Sign = nil },
	} {
		r := good
		edit(&r)
		if _, err := Fetch(t.Context(), http.DefaultClient, r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
