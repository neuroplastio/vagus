package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// A build has a name and an identity, set by `make dist` through -ldflags:
// version is the name (YY.MM.DD for a stable release, YY.MM.DD-dev.<sha7>
// for a build of main), commit the full commit, and channel the engram
// channel it is published to. A build on no channel is named after its short
// commit.
var (
	version  string
	commit   string
	channel  string
	modified string // "true" when the tree had uncommitted changes
)

type buildStamp struct {
	version, commit, channel string
	modified                 bool
}

func printVersion(w io.Writer) error {
	s := buildStamp{version: version, commit: commit, channel: channel, modified: modified == "true"}
	bi, _ := debug.ReadBuildInfo()
	_, err := io.WriteString(w, versionText(s, bi, runtime.GOOS, runtime.GOARCH))
	return err
}

// versionText prints "vagus <name> (<commit>)" for a published build and
// "vagus <name> (local build)" for any other, then the Go version and
// os/arch. An unstamped build takes its commit from the VCS information Go
// recorded.
func versionText(s buildStamp, bi *debug.BuildInfo, goos, goarch string) string {
	goVersion := runtime.Version()
	if bi != nil {
		goVersion = bi.GoVersion
		if s.commit == "" {
			for _, kv := range bi.Settings {
				switch kv.Key {
				case "vcs.revision":
					s.commit = kv.Value
				case "vcs.modified":
					s.modified = kv.Value == "true"
				}
			}
		}
	}
	name := s.version
	if name == "" {
		name = "dev"
		if s.commit != "" {
			name = shortCommit(s.commit)
			if s.modified {
				name += "+dirty"
			}
		}
	}
	id := "local build"
	if s.channel != "" && !s.modified && len(s.commit) == 40 {
		id = s.commit
	}
	return fmt.Sprintf("vagus %s (%s)\n%s %s/%s\n", name, id, goVersion, goos, goarch)
}

func shortCommit(c string) string {
	if len(c) > 7 {
		return c[:7]
	}
	return c
}
