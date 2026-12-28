package scanner

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// Spec: docs/specs/java-scan-and-missed-rules.md

const (
	maven429   = `FATAL Error remote Maven repositories returned 429 Too Many Requests for: https://repo.maven.apache.org/x`
	cacheError = `FATAL Error cannot open cache`
)

// trivyReportFor is a trivy report with one package and one vulnerability in it.
func trivyReportFor(pkg, cve string) string {
	purl := "pkg:maven/org.example/" + pkg + "@1.0.0"
	return `{"Results":[{"Target":"pom.xml","Class":"lang-pkgs","Type":"pom",` +
		`"Packages":[{"ID":"org.example:` + pkg + `:1.0.0","Name":"org.example:` + pkg + `","Version":"1.0.0","Identifier":{"PURL":"` + purl + `","UID":"u1"}}],` +
		`"Vulnerabilities":[{"VulnerabilityID":"` + cve + `","PkgName":"org.example:` + pkg + `","InstalledVersion":"1.0.0","FixedVersion":"1.0.1",` +
		`"PkgIdentifier":{"PURL":"` + purl + `","UID":"u1"},"Title":"t","Description":"d","Severity":"HIGH"}]}]}`
}

// writeReport is shell code that writes a report to the path after --output=.
func writeReport(report string) string {
	return "cat > \"$out\" <<'JSON'\n" + report + "\nJSON\n"
}

func failWith(stderr string) string { return "echo '" + stderr + "' >&2\nexit 1\n" }

// runFakeTrivy scans a project with a pom.xml. first and later are the shell
// code of the first scan and of every scan after it. It returns the trivy
// result and the arguments of each scan, without the database download.
func runFakeTrivy(t *testing.T, opts Options, first, later string) (Result, []string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "scans")
	fakeTools(t, map[string]string{"trivy": `out=
for a in "$@"; do
  case "$a" in
    --download-db-only|--version|version) exit 0;;
    --output=*) out="${a#*=}";;
  esac
done
[ "$1" = filesystem ] || exit 0
n=0
[ -f '` + log + `' ] && n=$(wc -l < '` + log + `')
echo "$*" >> '` + log + `'
if [ "$n" -eq 0 ]; then
` + first + `
else
` + later + `
fi
exit 0`})
	opts.Target = write(t, t.TempDir(), map[string]string{"pom.xml": "<project/>\n"})
	opts.TargetType = "directory"
	opts.Kinds = only(model.KindSCA)
	results := Run(context.Background(), opts)
	i := slices.IndexFunc(results, func(r Result) bool { return r.Run.Name == "trivy" })
	if i < 0 {
		t.Fatalf("no trivy run in %+v", results)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("trivy did not scan: %v, run %+v", err, results[i].Run)
	}
	return results[i], strings.Split(strings.TrimSpace(string(data)), "\n")
}

func offlineScan(args string) bool {
	return slices.Contains(strings.Fields(args), "--offline-scan")
}

func wantFailed(t *testing.T, r Result) {
	t.Helper()
	if r.Run.Status != "error" || r.Run.Error == "" {
		t.Errorf("status %q, error %q; want status error with a message", r.Run.Status, r.Run.Error)
	}
}

func wantScans(t *testing.T, scans []string, want int) {
	t.Helper()
	if len(scans) != want {
		t.Errorf("trivy scanned %d times, want %d:\n%s", len(scans), want, strings.Join(scans, "\n"))
	}
}

func TestV1MavenBlockedRetriesOffline(t *testing.T) {
	r, scans := runFakeTrivy(t, Options{}, failWith(maven429), writeReport(trivyReportFor("second", "CVE-2024-0002")))
	if r.Run.Status != "ok" {
		t.Errorf("status %q (%s), want ok", r.Run.Status, r.Run.Error)
	}
	if len(r.Findings) != 1 {
		t.Errorf("%d findings, want the one of the second scan", len(r.Findings))
	}
	if len(r.Packages) != 1 || !strings.Contains(r.Packages[0].Name, "second") {
		t.Errorf("packages %+v, want the one of the second scan", r.Packages)
	}
	if !strings.Contains(r.Run.Error, "Maven") {
		t.Errorf("warning %q does not name Maven", r.Run.Error)
	}
	// The spec fixes the meaning, not the words.
	if !regexp.MustCompile(`(?i)incomplete|not (be )?complete|missing|\bmiss\b|partial`).MatchString(r.Run.Error) {
		t.Errorf("warning %q does not say that results may be missing", r.Run.Error)
	}
	wantScans(t, scans, 2)
	if offlineScan(scans[0]) || !offlineScan(scans[len(scans)-1]) {
		t.Errorf("only the second scan should have --offline-scan:\n%s", strings.Join(scans, "\n"))
	}
}

func TestV2MavenRetryFailsOnce(t *testing.T) {
	for name, stderr := range map[string]string{"same error": maven429, "other error": cacheError} {
		t.Run(name, func(t *testing.T) {
			r, scans := runFakeTrivy(t, Options{}, failWith(maven429), failWith(stderr))
			wantFailed(t, r)
			wantScans(t, scans, 2)
		})
	}
}

func TestV3OtherErrorIsNotRetried(t *testing.T) {
	r, scans := runFakeTrivy(t, Options{}, failWith(cacheError), writeReport(trivyReportFor("second", "CVE-2024-0002")))
	wantFailed(t, r)
	wantScans(t, scans, 1)
}

func TestV4SuccessIsNotRetried(t *testing.T) {
	r, scans := runFakeTrivy(t, Options{}, writeReport(trivyReportFor("first", "CVE-2024-0001")), failWith(cacheError))
	if r.Run.Status != "ok" || r.Run.Error != "" {
		t.Errorf("status %q, error %q; want ok without a warning", r.Run.Status, r.Run.Error)
	}
	if len(r.Findings) != 1 || len(r.Packages) != 1 {
		t.Errorf("%d findings, %d packages; want 1 and 1", len(r.Findings), len(r.Packages))
	}
	wantScans(t, scans, 1)
	if offlineScan(scans[0]) {
		t.Errorf("--offline-scan in a normal scan: %s", scans[0])
	}
}

func TestV5UntrustedIsNotRetried(t *testing.T) {
	r, scans := runFakeTrivy(t, Options{Untrusted: true}, failWith(maven429), writeReport(trivyReportFor("second", "CVE-2024-0002")))
	wantFailed(t, r)
	wantScans(t, scans, 1)
	if !offlineScan(scans[0]) {
		t.Errorf("no --offline-scan in an untrusted scan: %s", scans[0])
	}
}

func TestV6FirstReportIsNotReused(t *testing.T) {
	r, scans := runFakeTrivy(t, Options{}, writeReport(trivyReportFor("first", "CVE-2024-0001"))+failWith(maven429), "exit 0")
	wantFailed(t, r)
	if len(r.Findings) != 0 || len(r.Packages) != 0 {
		t.Errorf("results of the failed first scan were used: %+v %+v", r.Findings, r.Packages)
	}
	wantScans(t, scans, 2)
}
