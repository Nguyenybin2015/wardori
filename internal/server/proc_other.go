//go:build !unix

package server

import (
	"io/fs"
	"os/exec"
)

func killGroup(*exec.Cmd) {}

func pidAlive(int) bool { return true }

func ownedBySelf(fs.FileInfo) bool { return false }
