//go:build unix

package scanners

import (
	"os/exec"
	"syscall"
)

// killGroup runs the tool in its own process group and kills the whole group on cancellation,
// so wrapper scripts (node, python shims) do not leave orphans holding the output pipes.
func killGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
