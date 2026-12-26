//go:build unix

package server

import (
	"io/fs"
	"os"
	"os/exec"
	"syscall"
)

// killGroup makes cancellation reach the helpers that git starts, not only git itself.
func killGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

func pidAlive(pid int) bool {
	return syscall.Kill(pid, 0) != syscall.ESRCH
}

func ownedBySelf(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Getuid())
}
