package main

import (
	"context"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionText(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	vcs := func(modified bool) *debug.BuildInfo {
		m := "false"
		if modified {
			m = "true"
		}
		return &debug.BuildInfo{
			GoVersion: "go1.27.4",
			Main:      debug.Module{Path: "neuroplast.io/vagus", Version: "(devel)"},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: sha},
				{Key: "vcs.modified", Value: m},
			},
		}
	}
	bare := &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"}}
	tests := []struct {
		name  string
		stamp buildStamp
		bi    *debug.BuildInfo
		want  string
	}{
		{"stable", buildStamp{version: "26.12.04", commit: sha, channel: "stable"}, vcs(false), "vagus 26.12.04 (" + sha + ")"},
		{"dev", buildStamp{version: "26.12.04-dev.0123456", commit: sha, channel: "dev"}, bare, "vagus 26.12.04-dev.0123456 (" + sha + ")"},
		{"make build", buildStamp{commit: sha}, bare, "vagus 0123456 (local build)"},
		{"make build, modified", buildStamp{commit: sha, modified: true}, bare, "vagus 0123456+dirty (local build)"},
		{"go build", buildStamp{}, vcs(false), "vagus 0123456 (local build)"},
		{"go build, modified", buildStamp{}, vcs(true), "vagus 0123456+dirty (local build)"},
		{"go run", buildStamp{}, bare, "vagus dev (local build)"},
		{"no build info", buildStamp{}, nil, "vagus dev (local build)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := versionText(tt.stamp, tt.bi, "linux", "amd64")
			first, second, _ := strings.Cut(got, "\n")
			if first != tt.want {
				t.Errorf("got %q, want %q", first, tt.want)
			}
			if tt.bi != nil && second != "go1.27.4 linux/amd64\n" {
				t.Errorf("second line %q", second)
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
