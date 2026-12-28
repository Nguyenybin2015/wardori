package server

// Tests of docs/specs/export-findings.md after its review.

import (
	"strings"
	"testing"
)

func (c *client) exported(params string) string {
	c.Helper()
	_, body := c.file("/api/findings/export?" + params)
	return body
}

func TestX6HugeLineNumber(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	f := finding("1")
	f.Location.StartLine = 3_000_000_000
	c.newToken().push(testReport(f))
	for _, format := range []string{"csv", "html"} {
		if out := c.exported("format=" + format); !strings.Contains(out, "3000000000") {
			t.Errorf("%s does not have the line: %s", format, out)
		}
	}
}

// Excel splits at semicolons where the comma is the decimal separator. Then a
// cell can start in the middle of a text.
func TestC3NoFormulasAfterOtherSeparators(t *testing.T) {
	for in, want := range map[string]string{
		"x;=1+1;":         "x;'=1+1;",
		"x;@SUM(A1)":      "x;'@SUM(A1)",
		"x\n=1+1":         "\"x\n'=1+1\"",
		"x\t-1":           "x\t'-1",
		`x; "=1+1&"`:      `"x;' ""=1+1&"""`,
		"=1;=2":           "'=1;'=2",
		"a;b":             "a;b",
		"a - b = c":       "a - b = c",
		"src/a-b/c+d.php": "src/a-b/c+d.php",
	} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestX3HTMLNamesNobodyWhileOwnersAreOff(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	f := finding("1")
	f.Ignored, f.IgnoreReason = true, "accepted in the file"
	c.newToken().push(testReport(f))
	c.turn(false, "riskOwner")
	if out := c.exported("format=html&status=ignored"); !strings.Contains(out, "accepted in the file") || strings.Contains(out, "Owner") {
		t.Errorf("want the reason and no owner: %s", out)
	}
}
