package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Verification is outbound only when an operator installs a widget secret.
func turnstile(secret string, client *http.Client) func(context.Context, string, string, string, netip.Addr) bool {
	return func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		form := url.Values{"secret": {secret}, "response": {token}, "remoteip": {ip.String()}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://challenges.cloudflare.com/turnstile/v0/siteverify", strings.NewReader(form.Encode()))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := client.Do(req)
		if err != nil {
			return false
		}
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 16384))
			_ = res.Body.Close()
		}()
		var v struct {
			Success  bool   `json:"success"`
			Hostname string `json:"hostname"`
			Action   string `json:"action"`
			CData    string `json:"cdata"`
		}
		u, err := url.Parse(origin)
		return err == nil && res.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&v) == nil && v.Success && strings.EqualFold(v.Hostname, u.Hostname()) && v.Action == "web_derp_route" && v.CData == endpoint
	}
}
