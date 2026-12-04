package main

import (
	"context"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionText(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	vcs := func(version string, modified bool) *debug.BuildInfo {
		m := "false"
		if modified {
			m = "true"
		}
		return &debug.BuildInfo{
			GoVersion: "go1.27.4",
			Main:      debug.Module{Path: "neuroplast.io/vagus", Version: version},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: sha},
				{Key: "vcs.modified", Value: m},
			},
		}
	}
	tests := []struct {
		name     string
		ver, rev string
		bi       *debug.BuildInfo
		want     string
	}{
		{"stamped release", "v0.1.0", sha, vcs("(devel)", false), "vagus v0.1.0 (commit 0123456789ab)\ngo1.27.4 linux/amd64\n"},
		{"stamped commit only", "", sha, vcs("v0.0.0-20261204120000-fedcba987654", false), "vagus v0.0.0-20261204120000-fedcba987654 (commit 0123456789ab)\ngo1.27.4 linux/amd64\n"},
		{"module version", "", "", vcs("v0.1.0", false), "vagus v0.1.0 (commit 0123456789ab)\ngo1.27.4 linux/amd64\n"},
		{"devel checkout", "", "", vcs("(devel)", true), "vagus (devel) (commit 0123456789ab-dirty)\ngo1.27.4 linux/amd64\n"},
		{"go run", "", "", &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"}}, "vagus (devel)\ngo1.27.4 linux/amd64\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionText(tt.ver, tt.rev, tt.bi, "linux", "amd64"); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVersionCommands(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		if err := run(context.Background(), []string{arg}); err != nil {
			t.Errorf("vagus %s: %v", arg, err)
		}
	}
	err := run(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("usage %v does not list version", err)
	}
}
