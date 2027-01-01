package fix

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// checkBerryScripts fails when Yarn 2+ could run scripts during the install of
// the project in dir despite YARN_ENABLE_SCRIPTS=false: that setting does not
// cover the scripts of workspaces, nor dependencies marked "built: true".
func checkBerryScripts(stage, dir, lockName string) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("UNVERIFIED: Yarn Berry may run scripts despite YARN_ENABLE_SCRIPTS=false: "+format, args...)
	}

	rc := path.Join(dir, ".yarnrc.yml")
	data, err := readFile(stage, rc)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return refuse("cannot read %s: %w", rc, err)
	}
	var config any
	if err := yaml.Unmarshal(data, &config); err != nil {
		return refuse("cannot parse %s: %w", rc, err)
	}
	if hasBuilt(config) {
		return refuse("%s has dependenciesMeta with built: true", rc)
	}

	// The lockfile names every workspace.
	lockPath := path.Join(dir, lockName)
	data, err = readFile(stage, lockPath)
	if err != nil {
		return refuse("cannot read %s: %w", lockPath, err)
	}
	var lock map[string]any
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return refuse("cannot parse %s: %w", lockPath, err)
	}
	workspaces := []string{"."}
	for _, entry := range lock {
		fields, _ := entry.(map[string]any)
		resolution, _ := fields["resolution"].(string)
		if _, ws, ok := strings.Cut(resolution, "@workspace:"); ok {
			if !filepath.IsLocal(filepath.FromSlash(ws)) {
				return refuse("workspace %q is outside the project", ws)
			}
			workspaces = append(workspaces, ws)
		}
	}

	for _, ws := range workspaces {
		file := path.Join(dir, ws, npmManifest)
		data, err := readFile(stage, file)
		if err != nil {
			return refuse("cannot read %s: %w", file, err)
		}
		var manifest map[string]any
		if err := json.Unmarshal(data, &manifest); err != nil {
			return refuse("cannot parse %s: %w", file, err)
		}
		if hasBuilt(manifest) {
			return refuse("%s has dependenciesMeta with built: true", file)
		}
		scripts, _ := manifest["scripts"].(map[string]any)
		for _, name := range []string{"preinstall", "install", "postinstall"} {
			if _, ok := scripts[name]; ok {
				return refuse("%s has a %s script", file, name)
			}
		}
	}
	return nil
}

// hasBuilt reports whether a dependenciesMeta anywhere in v turns building on.
func hasBuilt(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "dependenciesMeta" {
				metas, _ := child.(map[string]any)
				for _, meta := range metas {
					fields, _ := meta.(map[string]any)
					if built, ok := fields["built"]; ok && built != false {
						return true
					}
				}
			}
			if hasBuilt(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasBuilt(child) {
				return true
			}
		}
	}
	return false
}
