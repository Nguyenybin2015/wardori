//go:build !unix

package server

import "os/exec"

func killGroup(*exec.Cmd) {}
