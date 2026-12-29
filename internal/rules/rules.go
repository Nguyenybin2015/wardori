// Package rules embeds Wardori's own SAST rules, written for Opengrep.
package rules

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed rules
var files embed.FS

// Materialize writes the rule files below dir and returns the directory to
// pass to opengrep's --config. dir is created when it does not exist.
func Materialize(dir string) (path string, err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return "", fmt.Errorf("rules: %w", err)
	}
	err = fs.WalkDir(files, "rules", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		if strings.HasPrefix(name, "rules/java/") {
			if data, err = addJavaPackages(data); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		return "", fmt.Errorf("rules: %w", err)
	}
	return filepath.Join(dir, "rules"), nil
}

// Count returns the number of embedded rules.
func Count() int {
	return count()
}

var count = sync.OnceValue(func() int {
	all, err := load()
	if err != nil {
		panic(err) // embedded data, checked by the tests
	}
	return len(all)
})

type rule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Severity  string   `yaml:"severity"`
	Message   string   `yaml:"message"`
	Metadata  struct {
		Title       string   `yaml:"title"`
		CWE         []string `yaml:"cwe"`
		OWASP       string   `yaml:"owasp"`
		Confidence  string   `yaml:"confidence"`
		Severity    string   `yaml:"severity"`
		Remediation string   `yaml:"remediation"`
		References  []string `yaml:"references"`
	} `yaml:"metadata"`

	file string // slash-separated, below rules/
}

func load() ([]rule, error) {
	var all []rule
	err := fs.WalkDir(files, "rules", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		var doc struct {
			Rules []rule `yaml:"rules"`
		}
		if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, r := range doc.Rules {
			r.file = name
			all = append(all, r)
		}
		return nil
	})
	return all, err
}
