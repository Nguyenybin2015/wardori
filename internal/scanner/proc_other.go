//go:build !unix && !windows

package scanner

import "os/exec"

func configureProcess(*exec.Cmd) {}
