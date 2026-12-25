package notices

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// Fails when a dependency or scanner was updated without running scripts/notices.sh.
func TestUpToDate(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	// Named in go.mod but not linked on Linux or macOS.
	unlinked := map[string]bool{"github.com/inconshreveable/mousetrap": true, "github.com/kr/text": true, "github.com/rogpeppe/go-internal": true}
	for _, m := range regexp.MustCompile(`(?m)^\t(\S+) (v\S+)`).FindAllStringSubmatch(string(mod), -1) {
		if !unlinked[m[1]] && !strings.Contains(Text, "\n"+m[1]+" "+m[2]+" (LICENSE") {
			t.Errorf("no licence text for %s %s: run scripts/notices.sh", m[1], m[2])
		}
	}
	for _, tool := range tools.All() {
		if !strings.Contains(Text, "\n"+tool.Name+" "+tool.Version+" (LICENSE)") {
			t.Errorf("no licence text for %s %s: run scripts/notices.sh", tool.Name, tool.Version)
		}
	}
}
