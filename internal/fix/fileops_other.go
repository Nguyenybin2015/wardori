//go:build !unix && !windows

package fix

func isCrossDeviceErr(error) bool { return false }

func clearReadOnlyIfWindows(string) {}
