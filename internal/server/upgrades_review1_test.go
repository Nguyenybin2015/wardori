package server

import (
	"strings"
	"testing"
)

// The introduction must not promise more than an entry without a version does.
func TestUpgradesTextWithoutAVersion(t *testing.T) {
	text := formatAIUpgrades(&upgradeList{Total: 1, Items: []*upgrade{{Name: "openssl", Version: "1.1.1n", Issues: 1, Findings: []upgradeFinding{{RuleID: "CVE-1"}}}}})
	if !strings.Contains(text, "no single version is known") || !strings.Contains(text, "unless it says that no single version is known") {
		t.Error(text)
	}
}

func TestUpgradeTargetNeverGoesBack(t *testing.T) {
	for _, c := range []struct{ ecosystem, from, fix string }{{"npm", "3.0.0", "2.0.1"}, {"deb", "1.1.1n-0+deb11u5", "1.1.1n-0+deb11u4"}} {
		if to, major := upgradeTarget(c.ecosystem, "x", c.from, []string{c.fix}); to != "" || major {
			t.Errorf("%s %s with fix %s: %q, %t, want nothing", c.ecosystem, c.from, c.fix, to, major)
		}
	}
}
