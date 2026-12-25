package scanner

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestCompareVersions(t *testing.T) {
	ordered := []string{"0.9", "1.0.0-alpha.1", "1.0b2", "1.0.0-rc.1", "1.0", "1.0.1", "1.1.1", "1.1.1c", "1.2", "1.10", "v1.11.0", "2.0~rc1", "2.0", "2.0-r1", "2.0-r12", "1:0.1"}
	for i := range len(ordered) - 1 {
		if CompareVersions(ordered[i], ordered[i+1]) >= 0 || CompareVersions(ordered[i+1], ordered[i]) <= 0 {
			t.Errorf("want %s < %s", ordered[i], ordered[i+1])
		}
	}
	if CompareVersions("v1.2", "1.2.0") != 0 {
		t.Error("v1.2 and 1.2.0 are equal")
	}
}

func TestFixedVersion(t *testing.T) {
	for _, c := range []struct{ eco, installed, fixes, want string }{
		{"npm", "4.17.15", ">=4.17.19", "4.17.19"},
		{"pypi", "2.2.0", "1.11.23, 2.1.11, 2.2.4, 3.0", "2.2.4"},
		{"go", "v1.6.0", "1.7.7", "v1.7.7"},
		{"npm", "1.0.0", "2.0.0-beta.1, 2.0.0", "2.0.0"},
		{"npm", "1.0.0", "2.0.0-beta.1", "2.0.0-beta.1"},
		{"npm", "3.0.0", "2.0.0", ""},
		{"npm", "3.0.0", "<1.0.0 || >4.0.0", ""},
		{"npm", "3.0.0", "", ""},
	} {
		if got := fixedVersion(c.eco, c.installed, strings.Split(c.fixes, ",")); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestPurlName(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": "org.apache.logging.log4j:log4j-core",
		"pkg:npm/%40babel/core@7.0.0?x=y":                      "@babel/core",
		"broken":                                               "",
	} {
		if got := purlName(purl); got != want {
			t.Errorf("%s: %q", purl, got)
		}
	}
}

// The expression handed to scanners must not exclude more than policy does.
func TestGlobExprMatchesPolicy(t *testing.T) {
	paths := []string{"docs", "docs/a.md", "docs/a/b.md", "a/docs/b", "x.min.js", "a/x.min.js", "app/[id]/p.tsx", "app/i/p.tsx", "docs2/a", "main.tf", "a/b/main.tf"}
	for _, g := range []string{"docs/", "docs", "docs/**", "**/docs/", "*.js", "**/*.js", "app/[id]/*", "./docs/", "a/**/main.tf", "**/main.tf", "a/?/main.tf"} {
		re := regexp.MustCompile(`^` + globExpr(g) + `$`)
		for _, p := range paths {
			if got, want := re.MatchString(p), policy.MatchGlob(g, p); got != want {
				t.Errorf("glob %q path %q: %v, policy says %v", g, p, got, want)
			}
		}
	}
}

func TestRedact(t *testing.T) {
	const secret = "hunter2hunter2"
	key := "AKIA" + strings.Repeat("Q7", 8)
	for _, in := range []string{
		`password = "` + secret + `"`,
		`{"api_key": "` + secret + `"}`,
		`const dbPassword: string = '` + secret + `'`,
		`token := ` + "`" + secret + "`",
		`ENV DB_PASSWORD=` + secret,
		`connect(host, passwd='` + secret + `')`,
		`if password == "` + secret + `":`,
		`postgres://user:` + secret + `@db/x`,
		`Authorization: Bearer ` + secret,
		`x = "` + key + `"`,
		"-----BEGIN RSA PRIVATE KEY-----\n" + secret + "\n",
	} {
		if out := redact(in); strings.Contains(out, secret) || strings.Contains(out, key) {
			t.Errorf("%s -> %s", in, out)
		}
	}
	for _, in := range []string{
		`subprocess.call(cmd, shell=True)`,
		`token = get_token(request)`,
		`cur.execute("SELECT * FROM users WHERE id = " + uid)`,
		`import x from "../components/authentication/index"`,
	} {
		if out := redact(in); out != in {
			t.Errorf("changed %s -> %s", in, out)
		}
	}
	if out := redactLiterals(`k = Fernet("abc")`); strings.Contains(out, "abc") {
		t.Error(out)
	}
}

func TestErrorText(t *testing.T) {
	j := testJob(TargetDirectory)
	got := j.errorText("\x1b[31mINFO starting\x1b[0m\n2026-01-01T00:00:00Z\tFATAL cannot read /scan/target/x with password=hunter2hunter2\n")
	if got != "FATAL cannot read <target>/x with password=***" {
		t.Errorf("%q", got)
	}
}

func TestEnviron(t *testing.T) {
	got := environ([]string{"PATH=/bin", "WARDORI_TOKEN=x", "DATABASE_URL=x", "GITHUB_TOKEN=x", "SEMGREP_RULES=x", "GITLEAKS_CONFIG=x", "https_proxy=p", "TRIVY_DB_REPOSITORY=r", "TRIVY_SEVERITY=LOW", "TRIVY_IGNORE_UNFIXED=true", "GRYPE_ONLY_FIXED=true", "AWS_REGION=r"}, false)
	if want := []string{"PATH=/bin", "https_proxy=p", "TRIVY_DB_REPOSITORY=r"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestImageRef(t *testing.T) {
	for ref, ok := range map[string]bool{
		"alpine": true, "alpine:latest": true, "ghcr.io/a/b:v1.2": true, "localhost:5000/x_y/z": true,
		"a/b@sha256:" + strings.Repeat("a", 64): true,
		"-v":                                    false, "--input=/etc/passwd": false, "dir:/etc": false, "sbom:/x.json": false, "/etc": false, "../x": false, "": false, "a b": false,
	} {
		if _, err := checkTarget(ref, TargetImage); (err == nil) != ok {
			t.Errorf("%q: %v", ref, err)
		}
	}
}
