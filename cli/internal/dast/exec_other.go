//go:build !unix

package dast

import "os/exec"

// setProcessGroup keeps exec's default (kill the process itself) where there are no process groups.
func setProcessGroup(*exec.Cmd) {}
