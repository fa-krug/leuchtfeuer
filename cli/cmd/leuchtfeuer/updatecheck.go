package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/selfupdate"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// EnvNoUpdateCheck turns the new-version notice off (any value but "", 0 and false).
const EnvNoUpdateCheck = "LEUCHTFEUER_NO_UPDATE_CHECK"

const (
	// updateCheckInterval is how long a check of the server's version holds.
	updateCheckInterval = 24 * time.Hour
	// updateCheckTimeout bounds the request of a check.
	updateCheckTimeout = 3 * time.Second
	// updateNoticeWait is how long a finished command still waits for a running check.
	updateNoticeWait = time.Second
)

// updateNoticeSkip are the commands that never check: CI and git hook commands run unattended,
// update says it anyway, completion and help print for scripts and the shell.
var updateNoticeSkip = map[string]bool{
	"run": true, "daily": true, "report-failure": true, "sbom": true, "dast": true,
	"precommit": true, "hook": true, "update": true, "completion": true, "help": true,
}

// stderrIsTerminal reports whether w is a terminal (tests replace it).
var stderrIsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// updateStatePath is the file that remembers the last check (tests replace it).
var updateStatePath = func() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "leuchtfeuer", "update-check.json")
}

// updateState is the last check of a server's version.
type updateState struct {
	URL       string    `json:"url"`
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest"`
}

// updateCheck is a check running beside the command; latest is set before done closes.
type updateCheck struct {
	done   chan struct{}
	cancel context.CancelFunc
	latest string
}

// startUpdateCheck starts finding out the server's version for the notice after cmd, when a
// person runs cmd in a terminal: a check younger than a day is reused, else GET /api/health
// (without a token) runs while cmd does.
func (g *globalOpts) startUpdateCheck(cmd *cobra.Command) {
	if !g.updateCheckWanted(cmd) {
		return
	}
	s, err := clientcfg.Load(nil)
	if err != nil || s.URLErr != nil || s.URL == "" {
		return
	}
	check := &updateCheck{done: make(chan struct{}), cancel: func() {}}
	g.update = check
	if st, ok := loadUpdateState(); ok && clientcfg.SameURL(st.URL, s.URL) && time.Since(st.CheckedAt) < updateCheckInterval && st.CheckedAt.Before(time.Now().Add(time.Minute)) {
		check.latest = st.Latest
		close(check.done)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), updateCheckTimeout)
	check.cancel = cancel
	go func() {
		defer close(check.done)
		cl := upload.New(s.URL, "")
		cl.MaxRetries = 0
		cl.FailFast = true
		cl.HTTP.Timeout = updateCheckTimeout
		var health struct {
			Version string `json:"version"`
		}
		if cl.Do(ctx, http.MethodGet, "/api/health", nil, &health) != nil || health.Version == "" {
			return
		}
		check.latest = health.Version
		saveUpdateState(s.URL, health.Version)
	}()
}

// finishUpdateCheck prints the notice when the server runs a newer release than this CLI. A check
// still running gets updateNoticeWait, then is dropped (the next command tries again).
func (g *globalOpts) finishUpdateCheck() {
	check := g.update
	if check == nil {
		return
	}
	g.update = nil
	defer check.cancel()
	t := time.NewTimer(updateNoticeWait)
	defer t.Stop()
	select {
	case <-check.done:
	case <-t.C:
		return
	}
	if !selfupdate.Newer(version.Version, check.latest) {
		return
	}
	fmt.Fprintf(g.stderr, "\n%s leuchtfeuer %s is available (this CLI is %s): run leuchtfeuer update\n",
		sym("ℹ"), printable(check.latest), printable(version.Version))
}

// updateCheckWanted: a person runs a command of theirs in a terminal, with a release build.
func (g *globalOpts) updateCheckWanted(cmd *cobra.Command) bool {
	if g.quiet || !selfupdate.IsRelease(version.Version) || !stderrIsTerminal(g.stderr) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvNoUpdateCheck))) {
	case "", "0", "false":
	default:
		return false
	}
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI"} {
		if os.Getenv(k) != "" {
			return false
		}
	}
	top := cmd
	for top.HasParent() && top.Parent().HasParent() {
		top = top.Parent()
	}
	return top.HasParent() && !updateNoticeSkip[top.Name()] && !strings.HasPrefix(top.Name(), "__")
}

func loadUpdateState() (updateState, bool) {
	var st updateState
	p := updateStatePath()
	if p == "" {
		return st, false
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) > 4<<10 || json.Unmarshal(b, &st) != nil {
		return st, false
	}
	return st, true
}

// saveUpdateState remembers the version url reported; failures only cost another check.
func saveUpdateState(url, latest string) {
	p := updateStatePath()
	if p == "" {
		return
	}
	b, err := json.Marshal(updateState{URL: url, CheckedAt: time.Now().UTC(), Latest: latest})
	if err != nil || os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".update-check-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), p) != nil {
		_ = os.Remove(tmp.Name())
	}
}
