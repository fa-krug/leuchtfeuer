//go:build !unix

package scanners

import "os/exec"

func killGroup(cmd *exec.Cmd) {}
