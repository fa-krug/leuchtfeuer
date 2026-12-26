// Package version holds build metadata injected with -ldflags "-X".
package version

import (
	"runtime"
	"runtime/debug"
)

// These variables are set at build time, for example:
//
//	go build -ldflags "-X github.com/fa-krug/leuchtfeuer/cli/internal/version.Version=0.1.0"
var (
	// Version is the semantic version of the CLI.
	Version = "0.0.0-dev"
	// Commit is the Git commit the binary was built from.
	Commit = ""
	// Date is the build date (RFC 3339).
	Date = ""
)

// Info describes the running binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit,omitempty"`
	Date      string `json:"date,omitempty"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

// Get returns the build information, falling back to the VCS stamp of the Go toolchain.
func Get() Info {
	commit := Commit
	if commit == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					commit = s.Value
				}
			}
		}
	}
	return Info{
		Version:   Version,
		Commit:    commit,
		Date:      Date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}
