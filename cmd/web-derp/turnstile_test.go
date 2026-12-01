package main

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTurnstileRequiresVerifiedHostActionAndEndpoint(t *testing.T) {
	for _, tc := range []struct {
		success            bool
		host, action, data string
		want               bool
	}{
		{true, "app.example", "web_derp_route", "endpoint", true},
		{true, "APP.EXAMPLE", "web_derp_route", "endpoint", true},
		{false, "app.example", "web_derp_route", "endpoint", false},
		{true, "other.example", "web_derp_route", "endpoint", false},
		{true, "app.example", "login", "endpoint", false},
		{true, "app.example", "web_derp_route", "other", false},
	} {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "challenges.cloudflare.com" || r.FormValue("response") != "proof" || r.FormValue("remoteip") != "192.0.2.1" || r.FormValue("secret") != "key" {
				t.Fatal("invalid siteverify request")
			}
			b := fmt.Sprintf(`{"success":%t,"hostname":%q,"action":%q,"cdata":%q}`, tc.success, tc.host, tc.action, tc.data)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b))}, nil
		})}
		if got := turnstile("key", client)(t.Context(), "https://app.example", "endpoint", "proof", netip.MustParseAddr("192.0.2.1")); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
