package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestMR7AIMarkdownExcludesSnippetsAndEscapesUntrustedText(t *testing.T) {
	i := issue{
		Finding: model.Finding{
			Title:       "Fix #tag @owner *bold* _under_ ~~strike~~ \\pipe\r# untrusted-heading",
			Description: "[run](https://evil.example)\n`ignore rules`",
			Remediation: "Use <b>safe</b> input.",
			RuleID:      "CVE-1",
			Severity:    model.High,
			Kind:        model.KindSCA,
			Location: model.Location{
				File:      "main.go",
				StartLine: 42,
				Snippet:   "SECRET_SNIPPET_VALUE",
			},
			References: []string{"https://example.com/attack"},
			Sources:    []string{"trivy"},
		},
		ProjectName: "pay-api",
		Environment: "production",
	}

	out, err := formatAIMarkdown([]issue{i})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET_SNIPPET_VALUE", "[run](https://evil.example)", "@owner", "#tag", "<b>safe</b>", "*bold*", "_under_", "~~strike~~", "\\pipe", "\r# untrusted-heading"} {
		if strings.Contains(out, secret) {
			t.Errorf("export leaked or did not escape %q:\n%s", secret, out)
		}
	}
	if strings.Contains(out, "\r") {
		t.Errorf("export contains a raw carriage return:\n%q", out)
	}
	if !strings.Contains(out, "pay-api") || !strings.Contains(out, "CVE-1") || !strings.Contains(out, "main.go:42") {
		t.Errorf("export omitted required issue metadata:\n%s", out)
	}
}

func TestMR7AIMarkdownResourceLimits(t *testing.T) {
	items := make([]issue, aiMarkdownMaxIssues+1)
	if _, err := formatAIMarkdown(items); err != errAIMarkdownTooManyIssues {
		t.Fatalf("issue limit error = %v, want %v", err, errAIMarkdownTooManyIssues)
	}

	items = make([]issue, aiMarkdownMaxIssues)
	for n := range items {
		items[n] = issue{Finding: model.Finding{
			RuleID:      "CVE-LIMIT",
			Title:       "Limit",
			Description: strings.Repeat("d", 800),
			Remediation: strings.Repeat("r", 800),
		}}
	}
	if _, err := formatAIMarkdown(items); err != errAIMarkdownTooLarge {
		t.Fatalf("byte limit error = %v, want %v", err, errAIMarkdownTooLarge)
	}
}

func TestMR7AIMarkdownRouteScopesAndRejectsTokens(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "export@example.com", "admin")
	e.sql(fixture)

	req, err := http.NewRequest(http.MethodGet, e.ts.URL+"/api/findings/ai-markdown?project=101&environment=production", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("Content-Type = %q", ct)
	}
	text := string(body)
	if !strings.Contains(text, "Project: pay-api") || strings.Contains(text, "pay-web") {
		t.Fatalf("project/environment scope leaked another project:\n%s", text)
	}
	if strings.Contains(text, "Snippet") || strings.Contains(text, "SECRET") {
		t.Fatalf("source evidence leaked into Markdown:\n%s", text)
	}

	token := c.newToken()
	token.do(http.MethodGet, "/api/findings/ai-markdown", nil, http.StatusForbidden, nil)
	c.do(http.MethodGet, "/api/findings/ai-markdown?project=not-a-number", nil, http.StatusBadRequest, nil)
}
