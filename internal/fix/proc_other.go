//go:build !unix && !windows

package fix

import "os/exec"

func configureProcess(*exec.Cmd) {}
