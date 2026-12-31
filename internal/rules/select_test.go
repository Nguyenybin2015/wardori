package rules

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// loadRules returns every rule below dir by its id, with YAML aliases resolved.
func loadRules(t *testing.T, dir string) map[string]map[string]any {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct{ Rules []map[string]any }
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, r := range doc.Rules {
			out[r["id"].(string)] = r
		}
	}
	return out
}

func TestSelect(t *testing.T) {
	src, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	all := loadRules(t, src)
	// Uses anchors that only rules left out define.
	want := []string{"wdr-py-open-redirect", "wdr-java-sql-injection"}
	dst := filepath.Join(t.TempDir(), "few")
	if err := Select(src, dst, want...); err != nil {
		t.Fatal(err)
	}
	got := loadRules(t, dst)
	if len(got) != len(want) {
		t.Fatalf("rules = %d, want %d", len(got), len(want))
	}
	for _, id := range want {
		if all[id] == nil || !reflect.DeepEqual(got[id], all[id]) {
			t.Errorf("%s is not the same rule", id)
		}
	}
	// The copy of a rule means the same, whatever YAML it is written with.
	every := filepath.Join(t.TempDir(), "all")
	if err := Select(src, every, slices.Collect(maps.Keys(all))...); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loadRules(t, every), all) {
		t.Error("rules differ after a copy")
	}
	// A check that silently runs without a rule would look clean.
	if err := Select(src, filepath.Join(t.TempDir(), "x"), "wdr-py-open-redirect", "no-such-rule"); err == nil {
		t.Error("unknown rule: no error")
	}
}
