package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func TestVerifyFast(t *testing.T) {
	if _, _, err := tools.Find("opengrep"); err != nil {
		t.Skip("opengrep is not installed")
	}
	const flaw = "const { exec } = require('child_process');\nrequire('express')().get('/', (req, res) => { exec('ls ' + req.query.d); });\n"
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "old.js"), flaw)
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "old")
	names := []string{"new.js", "app/[id]/page.js", "a b/c*d.js", "{x,y}.js", " lead/!n#.js", "dir /q?.js", `back\slash.js`, "é,$x.js"}
	for _, n := range names {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(n)), flaw)
	}
	res, err := executeVerify(t.Context(), dir, verifyFlags{fast: true, offline: true, jobs: 2, only: []string{"code"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Report.Findings {
		if !slices.Contains(got, f.Location.File) {
			got = append(got, f.Location.File)
		}
	}
	slices.Sort(got)
	for i, n := range names {
		names[i] = strings.ReplaceAll(n, `\`, "/") // reports use slashes only
	}
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("findings in %q, want %q: all changed files and only those", got, names)
	}
	if !slices.ContainsFunc(res.FilteredReport.Notes, func(n string) bool { return strings.HasPrefix(n, "fast check") }) || res.Incomplete {
		t.Errorf("notes %q, incomplete %t", res.FilteredReport.Notes, res.Incomplete)
	}
	res, err = executeVerify(t.Context(), dir, verifyFlags{offline: true, jobs: 2, only: []string{"code"}})
	if err != nil || len(res.FilteredReport.Notes) != 1 { // the one about the missing remote branch
		t.Errorf("without --fast: %v", err)
	}
}

func TestHookFast(t *testing.T) {
	if got := verifyCommandString("main", true, "--fast"); got != "wardori verify --staged --base 'main' --fast --format agent" {
		t.Error(got)
	}
}
