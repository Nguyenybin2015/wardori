//go:build !windows

package fix

import (
	"context"
	"os"
	"os/exec"
)

func buildVerifyCmd(ctx context.Context, verifyCmd string) *exec.Cmd {
	prog, args := verifyShellSpec("linux", verifyCmd, os.Getenv)
	return exec.CommandContext(ctx, prog, args...)
}
