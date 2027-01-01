package policy

import (
	"strings"
	"testing"
)

func TestAdmitSection(t *testing.T) {
	p, err := parse(strings.NewReader("version: 1\nadmit:\n  deny: [\"npm:left-pad\"]\n  min_age_days: 7\n"))
	if err != nil || len(p.Admit.Deny) != 1 || p.Admit.MinAgeDays != 7 {
		t.Fatalf("policy %+v, err %v", p, err)
	}
	for _, bad := range []string{
		"admit:\n  allow: [left-pad]\n",
		"admit:\n  deny: [\"gem:rails\"]\n",
		"admit:\n  min_age_days: -1\n",
		"admit:\n  min_weekly_downloads: -1\n",
	} {
		if _, err := parse(strings.NewReader("version: 1\n" + bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
