//go:build unix

package dast

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Cancelling a tool kills its whole process group: a child it started (like ZAP's JVM) does not survive.
func TestRunProcess_killsProcessGroup(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	script := filepath.Join(dir, "tool.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 60 &\necho $! > \"$1\"\nwait\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runProcess(ctx, Command{Path: script, Args: []string{pidFile}, Dir: dir}) }()
	var pid int
	for deadline := time.Now().Add(5 * time.Second); pid == 0; {
		data, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		if time.Now().After(deadline) {
			t.Fatal("the tool did not start its child")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("runProcess: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runProcess did not return after cancel")
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		if !alive(pid) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the tool's child survived the cancel")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestToolEnv(t *testing.T) {
	t.Setenv("LEUCHTFEUER_DAST_TOKEN", "x")
	t.Setenv("HTTPS_PROXY", "http://corporate:8080")
	env := strings.Join(toolEnv("/tmp/h", "http://127.0.0.1:9"), "\n")
	if strings.Contains(env, "LEUCHTFEUER_") || strings.Contains(env, "corporate") || !strings.Contains(env, "HOME=/tmp/h\n") ||
		!strings.Contains(env, "HTTPS_PROXY=http://127.0.0.1:9") || !strings.Contains(env, "NO_PROXY=") {
		t.Fatalf("toolEnv: %s", env)
	}
}

func TestTailBuffer(t *testing.T) {
	t.Parallel()
	b := newTailBuffer(5)
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defg"))
	if b.String() != "cdefg" {
		t.Fatalf("tail %q", b.String())
	}
}

// alive reports whether a process runs (a zombie waiting for its reaper does not).
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true // no /proc (macOS): trust kill
	}
	if i := strings.LastIndexByte(string(stat), ')'); i >= 0 && i+2 < len(stat) {
		return stat[i+2] != 'Z'
	}
	return true
}
