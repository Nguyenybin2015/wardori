package main

// Tests of docs/specs/tickets.md: the variables of the server.

import (
	"os"
	"strings"
	"testing"
)

func TestT29IssuesTokenIsReadFromTheEnvironment(t *testing.T) {
	cfg, err := serveConfig(mapGetenv(map[string]string{"WARDORI_DATABASE_URL": "postgres://x", "WARDORI_ISSUES_TOKEN": "issues", "WARDORI_GIT_TOKEN": "clone"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IssuesToken != "issues" || cfg.GitToken != "clone" {
		t.Errorf("IssuesToken %q and GitToken %q, want issues and clone", cfg.IssuesToken, cfg.GitToken)
	}
	cfg, err = serveConfig(mapGetenv(map[string]string{"WARDORI_DATABASE_URL": "postgres://x", "WARDORI_GIT_TOKEN": "clone"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IssuesToken != "" {
		t.Errorf("IssuesToken %q, want it empty when only WARDORI_GIT_TOKEN is set", cfg.IssuesToken)
	}
}

func TestT29VariablesAreDeclared(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", ".env.example", "docs/configuration.md"} {
		b, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"WARDORI_ISSUES_TOKEN", "WARDORI_ALLOW_PRIVATE_TICKETS"} {
			if !strings.Contains(string(b), name) {
				t.Errorf("%s does not mention %s", file, name)
			}
		}
	}
}
