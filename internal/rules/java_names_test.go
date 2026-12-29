package rules

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A new rule must not miss code that writes the class name with its package.
func TestN12JavaClassesHavePackages(t *testing.T) {
	noPackage := []string{"String", "ALLOW_ALL_HOSTNAME_VERIFIER"} // never written in full, and a full name next to another class would miss real code; a constant
	var walk func(file string, n *yaml.Node)
	walk = func(file string, n *yaml.Node) {
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 1 && strings.HasPrefix(n.Content[i-1].Value, "pattern") && c.Kind == yaml.ScalarNode {
				for _, class := range javaClasses(c.Value) {
					if javaPackages[class] == nil && !slices.Contains(noPackage, class) {
						t.Errorf("%s:%d: add the package of %s to javaPackages", file, c.Line, class)
					}
				}
			}
			walk(file, c)
		}
	}
	names, err := fs.Glob(files, "rules/java/*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	for _, file := range names {
		data, err := files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		walk(file, &doc)
	}
}
