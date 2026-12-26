package scanners

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// limitedBuffer keeps at most max bytes (the head for stdout, the tail for stderr).
type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	tail bool
	cut  bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.tail {
		b.buf.Write(p)
		if b.buf.Len() > b.max {
			data := b.buf.Bytes()
			keep := append([]byte(nil), data[len(data)-b.max:]...)
			b.buf.Reset()
			b.buf.Write(keep)
			b.cut = true
		}
		return n, nil
	}
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			p = p[:room]
			b.cut = true
		}
		b.buf.Write(p)
	} else {
		b.cut = true
	}
	return n, nil
}

// ExecResult is the outcome of a tool process.
type ExecResult struct {
	Stdout   []byte
	Stderr   string
	ExitCode int
	Duration time.Duration
}

// ExecError explains why a tool invocation is considered failed.
type ExecError struct {
	Bin      string
	ExitCode int
	Stderr   string
	Err      error
}

func (e *ExecError) Error() string {
	msg := e.Bin
	switch {
	case e.Err != nil && errors.Is(e.Err, context.DeadlineExceeded):
		msg += " timed out"
	case e.Err != nil:
		msg += ": " + e.Err.Error()
	default:
		msg += fmt.Sprintf(" exited with code %d", e.ExitCode)
	}
	if s := strings.TrimSpace(e.Stderr); s != "" {
		lines := strings.Split(s, "\n")
		if len(lines) > 15 {
			lines = lines[len(lines)-15:]
		}
		msg += ": " + strings.Join(lines, "\n")
	}
	return msg
}

// Command describes a tool invocation.
type Command struct {
	Bin  string
	Args []string
	Dir  string
	Env  []string
	// OK lists exit codes that are not errors (e.g. 1 = "findings found"). 0 is always OK.
	OK []int
	// Stdin is optional input.
	Stdin []byte
}

// Exec runs a command with a timeout. It returns an *ExecError for start failures, timeouts and
// exit codes outside cmd.OK.
func Exec(ctx context.Context, timeout time.Duration, c Command) (*ExecResult, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Bin, c.Args...)
	cmd.Dir = c.Dir
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "FORCE_COLOR=0", "TERM=dumb")
	cmd.Env = append(cmd.Env, c.Env...)
	cmd.WaitDelay = 2 * time.Second
	killGroup(cmd)
	stdout := &limitedBuffer{max: 512 << 20}
	stderr := &limitedBuffer{max: 64 << 10, tail: true}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	start := time.Now()
	err := cmd.Run()
	res := &ExecResult{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.String(), Duration: time.Since(start)}
	if ctx.Err() != nil {
		return res, &ExecError{Bin: c.Bin, Err: ctx.Err(), Stderr: res.Stderr}
	}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return res, &ExecError{Bin: c.Bin, Err: err, Stderr: res.Stderr}
		}
		res.ExitCode = ee.ExitCode()
		for _, ok := range c.OK {
			if ok == res.ExitCode {
				return res, nil
			}
		}
		return res, &ExecError{Bin: c.Bin, ExitCode: res.ExitCode, Stderr: res.Stderr}
	}
	return res, nil
}

var semverRe = regexp.MustCompile(`v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)`)

// ExtractVersion returns the first semantic version in s ("" if none).
func ExtractVersion(s string) string {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return m[1]
}

var (
	versionMu    sync.Mutex
	versionCache = map[string]string{}
)

// BinaryVersion reports the version of an installed tool. Go binaries are identified from their
// embedded module information (reliable for `go install`ed tools); others by running versionArgs.
func BinaryVersion(ctx context.Context, path string, versionArgs []string) string {
	key := path + "\x00" + strings.Join(versionArgs, " ")
	versionMu.Lock()
	if v, ok := versionCache[key]; ok {
		versionMu.Unlock()
		return v
	}
	versionMu.Unlock()
	v := ""
	if bi, err := buildinfo.ReadFile(path); err == nil && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		v = ExtractVersion(bi.Main.Version)
	}
	if v == "" && len(versionArgs) > 0 {
		res, err := Exec(ctx, 30*time.Second, Command{Bin: path, Args: versionArgs})
		if err == nil || res != nil {
			v = ExtractVersion(string(res.Stdout) + "\n" + res.Stderr)
		}
	}
	versionMu.Lock()
	versionCache[key] = v
	versionMu.Unlock()
	return v
}
