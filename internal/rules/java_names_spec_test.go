// Spec: docs/specs/java-qualified-names.md

package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// The parameter q of the spec examples, with its full name.
	javaRequest = "javax.servlet.http.HttpServletRequest q"

	// A line that ends with this mark must be reported by the rule after it.
	// A line without the mark must not be reported by any Java rule.
	javaMark = "// WANT "
)

// checkJavaLines scans the files once with every Java rule and compares each
// line with its mark.
func checkJavaLines(t *testing.T, files map[string]string) {
	t.Helper()
	got := reported(t, "java", files)
	for name, text := range files {
		for i, line := range strings.Split(text, "\n") {
			var rules []string
			for id, lines := range got[name] {
				if slices.Contains(lines, i+1) {
					rules = append(rules, id)
				}
			}
			slices.Sort(rules)
			code, want, marked := strings.Cut(line, javaMark)
			code = strings.TrimSpace(code)
			switch {
			case marked && !slices.Contains(rules, want):
				t.Errorf("%s:%d: reported by %v, want %s: %s", name, i+1, rules, want, code)
			case !marked && len(rules) > 0:
				t.Errorf("%s:%d: reported by %v, want no finding: %s", name, i+1, rules, code)
			}
		}
	}
}

func TestN1PathTraversalQualifiedSinks(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N1.java": `class N1 {
    void direct(` + javaRequest + `) throws Exception {
        new java.io.FileInputStream(q.getParameter("f")); // WANT wdr-java-path-traversal
    }
    void output(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileOutputStream(x, false); // WANT wdr-java-path-traversal
    }
    void reader(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileReader(x); // WANT wdr-java-path-traversal
    }
    void files(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        java.nio.file.Files.readString(x); // WANT wdr-java-path-traversal
    }
}
`})
}

func TestN2QualifiedStaticCalls(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N2.java": `class N2 {
    void run() throws Exception {
        java.security.MessageDigest.getInstance("MD5"); // WANT wdr-java-weak-hash
        javax.crypto.Cipher.getInstance("DES"); // WANT wdr-java-weak-cipher
    }
}
`})
}

func TestN3OpenRedirectJakartaAndJavax(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	for _, root := range []string{"jakarta", "javax"} {
		files[root+".java"] = "class Redirect_" + root + " {\n" +
			"    void run(" + root + ".servlet.http.HttpServletRequest r, " + root + ".servlet.http.HttpServletResponse s) throws Exception {\n" +
			"        s.sendRedirect(r.getParameter(\"u\")); // WANT wdr-java-open-redirect\n" +
			"    }\n}\n"
	}
	checkJavaLines(t, files)
}

func TestN4SQLInjectionQualifiedStatement(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N4.java": `class N4 {
    void run(` + javaRequest + `, java.sql.Statement s) throws Exception {
        s.addBatch("select " + q.getParameter("a")); // WANT wdr-java-sql-injection
    }
}
`})
}

// The first method of N5 and N6 shows that the source and the sink are known,
// so the safe lines are not silent for another reason.
func TestN5QualifiedSanitizersAreSafe(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N5.java": `class N5 {
    void control(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileInputStream("/d/" + x); // WANT wdr-java-path-traversal
    }
    void fileName(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileInputStream("/d/" + java.nio.file.Paths.get(x).getFileName());
    }
    void number(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileInputStream("/d/" + java.lang.Integer.parseInt(x));
    }
    void uuid(` + javaRequest + `) throws Exception {
        String x = q.getParameter("f");
        new java.io.FileInputStream("/d/" + java.util.UUID.fromString(x));
    }
}
`})
}

func TestN6SameClassNameInOtherPackage(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N6.java": `class N6 {
    void control(` + javaRequest + `) throws Exception {
        new java.io.FileInputStream(q.getParameter("f")); // WANT wdr-java-path-traversal
        java.security.MessageDigest.getInstance("MD5"); // WANT wdr-java-weak-hash
    }
    void other(` + javaRequest + `) throws Exception {
        new my.other.FileInputStream(q.getParameter("f"));
        my.other.MessageDigest.getInstance("MD5");
    }
}
`})
}

func TestN7QualifiedCookie(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N7.java": `class N7 {
    void unsafe(javax.servlet.http.HttpServletResponse s, String v) {
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("session", v);
        s.addCookie(c); // WANT wdr-java-insecure-cookie
    }
    void safe(javax.servlet.http.HttpServletResponse s, String v) {
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("session", v);
        c.setHttpOnly(true);
        c.setSecure(true);
        s.addCookie(c);
    }
}
`})
}

// reported drops repeated results, so this test counts the raw ones.
func TestN8ImportAndQualifiedNameReportOnce(t *testing.T) {
	t.Parallel()
	config, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	text := `import java.io.*;

class N8 {
    void run(` + javaRequest + `) throws Exception {
        new FileInputStream(q.getParameter("f"));
        new java.io.FileInputStream(q.getParameter("f"));
    }
}
`
	if err := os.WriteFile(filepath.Join(src, "N8.java"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := opengrep(t, "scan", "--json", "--quiet", "--no-rewrite-rule-ids", "--taint-intrafile", "--enable-interfile",
		"-j", "2", "--config", filepath.Join(config, "java"), src)
	if err != nil {
		t.Fatalf("opengrep: %v\n%s", err, out)
	}
	var report struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := []string{}
	for _, r := range report.Results {
		got = append(got, fmt.Sprintf("line %d: %s", r.Start.Line, r.CheckID))
	}
	slices.Sort(got)
	want := []string{"line 5: wdr-java-path-traversal", "line 6: wdr-java-path-traversal"}
	if !slices.Equal(got, want) {
		t.Errorf("results %q, want %q", got, want)
	}
}

func TestN9QualifiedParameterTypes(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N9.java": `class N9 {
    void uuid(@RequestParam java.util.UUID id) throws Exception {
        new FileInputStream("/d/" + id);
    }
    void string(@RequestParam java.lang.String name) throws Exception {
        new FileInputStream("/d/" + name); // WANT wdr-java-path-traversal
    }
}
`})
}

func TestN10QualifiedXXE(t *testing.T) {
	t.Parallel()
	checkJavaLines(t, map[string]string{"N10.java": `class N10 {
    void unsafe() throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        f.newDocumentBuilder(); // WANT wdr-java-xxe
    }
    void safe() throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.newDocumentBuilder();
    }
}
`})
}

func TestN11MaterializedRules(t *testing.T) {
	t.Parallel()
	config, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("rule count and other languages", func(t *testing.T) {
		total := 0
		err := fs.WalkDir(files, "rules", func(name string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			source, err := files.ReadFile(name)
			if err != nil {
				return err
			}
			written, err := os.ReadFile(filepath.Join(config, filepath.FromSlash(strings.TrimPrefix(name, "rules/"))))
			if err != nil {
				return err
			}
			if !strings.HasPrefix(name, "rules/java/") && !bytes.Equal(source, written) {
				t.Errorf("%s: written file differs from the embedded file", name)
			}
			ids := func(data []byte) (all []string) {
				var doc struct {
					Rules []rule `yaml:"rules"`
				}
				if err := yaml.Unmarshal(data, &doc); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				for _, r := range doc.Rules {
					all = append(all, r.ID)
				}
				return all
			}
			before, after := ids(source), ids(written)
			if !slices.Equal(before, after) {
				t.Errorf("%s: written rules %v, want %v", name, after, before)
			}
			total += len(after)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if total != Count() {
			t.Errorf("%d rules written, Count() = %d", total, Count())
		}
	})

	t.Run("opengrep validate", func(t *testing.T) {
		if out, err := opengrep(t, "validate", filepath.Join(config, "java")); err != nil {
			t.Errorf("validate: %v\n%s", err, out)
		}
	})

	t.Run("old fixtures", func(t *testing.T) {
		testdata, err := filepath.Abs(filepath.Join("testdata", "java"))
		if err != nil {
			t.Fatal(err)
		}
		out, err := opengrep(t, "test", "--strict", "--json", "--config", filepath.Join(config, "java"), testdata)
		if err != nil {
			t.Errorf("opengrep test: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "wdr-java-path-traversal") {
			t.Errorf("the Java fixtures were not tested: %s", out)
		}
	})
}
