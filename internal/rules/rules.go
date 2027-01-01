// Package rules embeds Wardori's own SAST rules, written for Opengrep.
package rules

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed rules
var files embed.FS

// Materialize writes the rule files below dir and returns the directory to
// pass to opengrep's --config. dir is created when it does not exist. Given
// languages, named as the directories below rules, it leaves out the others.
func Materialize(dir string, languages ...string) (path string, err error) {
	for _, l := range languages {
		if _, err := fs.Stat(files, "rules/"+l); err != nil {
			return "", fmt.Errorf("rules: no rules for %q", l)
		}
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", fmt.Errorf("rules: %w", err)
	}
	err = fs.WalkDir(files, "rules", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		if d.IsDir() {
			if name != "rules" && len(languages) > 0 && !slices.Contains(languages, d.Name()) {
				return fs.SkipDir
			}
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

// Digest returns a deterministic SHA-256 hex digest over all embedded rule
// files in sorted path order.
func Digest() string {
	return rulesDigest()
}

var rulesDigest = sync.OnceValue(func() string {
	var names []string
	err := fs.WalkDir(files, "rules", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			names = append(names, name)
		}
		return nil
	})
	if err != nil {
		panic(err) // embedded data
	}
	slices.Sort(names)
	h := sha256.New()
	for _, name := range names {
		data, err := files.ReadFile(name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(data)
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(hex.EncodeToString(sum[:])))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
})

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
