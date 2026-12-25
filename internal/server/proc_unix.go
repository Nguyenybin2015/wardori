//go:build unix

package server

import (
	"os/exec"
	"syscall"
)

// killGroup makes cancellation reach the helpers that git starts, not only git itself.
func killGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
