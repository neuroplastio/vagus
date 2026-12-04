package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// Set by the release builds with -ldflags "-X main.version=… -X main.commit=…".
var (
	version string
	commit  string
)

func printVersion(w io.Writer) error {
	bi, _ := debug.ReadBuildInfo()
	_, err := io.WriteString(w, versionText(version, commit, bi, runtime.GOOS, runtime.GOARCH))
	return err
}

// versionText falls back to the build info Go records when the build was not
// stamped: the module version, else "(devel)", and the VCS revision.
func versionText(ver, rev string, bi *debug.BuildInfo, goos, goarch string) string {
	rev = shortRev(rev)
	goVersion := runtime.Version()
	if bi != nil {
		goVersion = bi.GoVersion
		if ver == "" && bi.Main.Version != "(devel)" {
			ver = bi.Main.Version
		}
		if rev == "" {
			modified := false
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = shortRev(s.Value)
				case "vcs.modified":
					modified = s.Value == "true"
				}
			}
			if rev != "" && modified {
				rev += "-dirty"
			}
		}
	}
	if ver == "" {
		ver = "(devel)"
	}
	line := "vagus " + ver
	if rev != "" {
		line += " (commit " + rev + ")"
	}
	return fmt.Sprintf("%s\n%s %s/%s\n", line, goVersion, goos, goarch)
}

func shortRev(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}
