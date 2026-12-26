package dast

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// killWait is how long a killed tool may take to release its output pipes.
const killWait = 5 * time.Second

// runProcess runs cmd as a process in its own process group. When ctx ends, the whole group is killed: ZAP's
// launcher starts a JVM, and the JVM must not outlive a cancelled scan.
func runProcess(ctx context.Context, c Command) error {
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Dir = c.Dir
	cmd.Env = c.Env
	cmd.Stdout = c.Stdout
	cmd.Stderr = c.Stderr
	cmd.WaitDelay = killWait
	setProcessGroup(cmd)
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// tailBuffer keeps the last bytes written to it (a tool's output for error messages; masked before use).
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newTailBuffer(n int) *tailBuffer { return &tailBuffer{max: n} }

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = append(b.buf[:0], b.buf[over:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.ToValidUTF8(string(b.buf), "")
}

// toolEnv is the environment of ZAP and Nuclei: the process's own without Leuchtfeuer's settings and proxies,
// HOME in the scan's directory, and every proxy variable pointing at the run's local proxy, so that no part
// of a tool can reach anything but the target.
func toolEnv(home, proxyURL string) []string {
	var env []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "LEUCHTFEUER_") || strings.HasSuffix(upper, "_PROXY") || upper == "HOME" ||
			upper == "XDG_CONFIG_HOME" || upper == "XDG_CACHE_HOME" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "XDG_CONFIG_HOME="+home+"/.config", "XDG_CACHE_HOME="+home+"/.cache")
	if proxyURL != "" {
		env = append(env, "HTTP_PROXY="+proxyURL, "HTTPS_PROXY="+proxyURL, "ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL, "https_proxy="+proxyURL, "all_proxy="+proxyURL, "NO_PROXY=", "no_proxy=")
	}
	return env
}

// exitedWith reports whether err is an exit of the process with one of codes.
func exitedWith(err error, codes ...int) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	for _, c := range codes {
		if ee.ExitCode() == c {
			return true
		}
	}
	return false
}
