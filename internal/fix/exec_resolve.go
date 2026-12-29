package fix

import (
	"path/filepath"
	"runtime"
	"strings"
)

func resolveTool(name string) (string, error) {
	return resolveToolPath(runtime.GOOS, name, lookPath)
}

func resolveToolPath(goos, name string, lookup func(string) (string, error)) (string, error) {
	if goos != "windows" {
		return lookup(name)
	}
	if strings.ContainsAny(name, `/\`) {
		p, err := lookup(name)
		if err == nil {
			return p, nil
		}
		if filepath.Ext(name) == "" {
			if exePath, e := lookup(name + ".exe"); e == nil {
				return exePath, nil
			}
		}
		return "", err
	}
	if filepath.Ext(name) != "" {
		return lookup(name)
	}

	var exts []string
	switch strings.ToLower(name) {
	case "npm", "pnpm", "yarn", "npx", "corepack":
		exts = []string{".cmd", ".bat", ".exe"}
	default:
		exts = []string{".exe", ".cmd", ".bat"}
	}

	basePath, baseErr := lookup(name)
	if baseErr == nil && filepath.Ext(basePath) != "" {
		return basePath, nil
	}
	for _, ext := range exts {
		if p, err := lookup(name + ext); err == nil {
			return p, nil
		}
	}
	if baseErr == nil {
		return basePath, nil
	}
	return "", baseErr
}
