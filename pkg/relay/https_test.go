package relay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"neuroplast.io/web-derp/pkg/handoff"
)

func TestSharedHTTPS(t *testing.T) {
	const origin = "https://app.example"
	const routes = "/v1/routes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	issuer, err := newIssuer(Admission{Origins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name             string
		admitted, native bool
		issue, preflight int
	}{
		{"browser", true, false, 403, 204}, {"native", false, true, 201, 404}, {"both", true, true, 201, 204},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &router{}
			if tt.admitted {
				r.issuer = issuer
			}
			h, err := httpsHandler(r, tt.native)
			if err != nil {
				t.Fatal(err)
			}
			do := func(method, path, from string) int {
				req := httptest.NewRequest(method, path, strings.NewReader(""))
				req.Header.Set("Content-Type", "application/octet-stream")
				if from != "" {
					req.Header.Set("Origin", from)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w.Code
			}
			if got := do(http.MethodPost, handoff.Path, ""); got != tt.issue {
				t.Fatalf("native POST = %d, want %d", got, tt.issue)
			}
			if got := do(http.MethodOptions, routes, origin); got != tt.preflight {
				t.Fatalf("browser preflight = %d, want %d", got, tt.preflight)
			}
			if tt.native && do(http.MethodPost, handoff.Path, origin) != 415 {
				t.Fatal("native handler accepted browser origin")
			}
			if tt.admitted && do(http.MethodPost, routes, "") != 403 {
				t.Fatal("native caller crossed into browser admission")
			}
		})
	}
}
