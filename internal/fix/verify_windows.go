//go:build windows

package fix

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func quoteWinArg(p string) string {
	if strings.ContainsAny(p, " \t") && !(strings.HasPrefix(p, `"`) && strings.HasSuffix(p, `"`)) {
		return `"` + p + `"`
	}
	return p
}

func buildVerifyCmd(ctx context.Context, verifyCmd string) *exec.Cmd {
	prog, args := verifyShellSpec("windows", verifyCmd, os.Getenv)
	base := strings.ToLower(filepath.Base(prog))
	if base == "cmd.exe" || base == "cmd" {
		cmd := exec.CommandContext(ctx, prog)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CmdLine: quoteWinArg(prog) + ` /D /S /C "` + verifyCmd + `"`,
		}
		return cmd
	}
	return exec.CommandContext(ctx, prog, args...)
}
