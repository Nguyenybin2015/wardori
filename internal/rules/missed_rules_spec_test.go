package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Spec: docs/specs/java-scan-and-missed-rules.md

const (
	templateRule   = "wdr-py-template-injection"
	storedCodeRule = "wdr-js-stored-code-injection"
	codeRule       = "wdr-js-code-injection"
)

// reported scans the files with the rules of one language and returns the
// lines each rule reports: file, then rule, then lines.
func reported(t *testing.T, language string, files map[string]string) map[string]map[string][]int {
	t.Helper()
	config, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(src, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The flags that matter for data flow in internal/scanner/opengrep.go.
	out, err := opengrep(t, "scan", "--json", "--quiet", "--no-rewrite-rule-ids", "--taint-intrafile", "--enable-interfile",
		"-j", "2", "--config", filepath.Join(config, language), src)
	if err != nil {
		t.Fatalf("opengrep: %v\n%s", err, out)
	}
	var report struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(report.Errors) > 0 {
		t.Fatalf("scan errors: %s", report.Errors)
	}
	got := map[string]map[string][]int{}
	for name := range files {
		got[name] = map[string][]int{}
	}
	for _, r := range report.Results {
		lines := got[filepath.Base(r.Path)]
		if !slices.Contains(lines[r.CheckID], r.Start.Line) {
			lines[r.CheckID] = append(lines[r.CheckID], r.Start.Line)
		}
	}
	return got
}

// checkMarked wants the rule to report exactly the lines that contain WANT.
func checkMarked(t *testing.T, language, ruleID string, files map[string]string) {
	t.Helper()
	got := reported(t, language, files)
	for name, text := range files {
		t.Run(name, func(t *testing.T) {
			var want []int
			for i, line := range strings.Split(text, "\n") {
				if strings.Contains(line, "WANT") {
					want = append(want, i+1)
				}
			}
			lines := got[name][ruleID]
			slices.Sort(lines)
			if !slices.Equal(lines, want) {
				t.Errorf("%s reported lines %v, want %v in:\n%s", ruleID, lines, want, text)
			}
		})
	}
}

func ruleByID(t *testing.T, id string) (rule, bool) {
	t.Helper()
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if r.ID == id {
			return r, true
		}
	}
	return rule{}, false
}

const flaskHead = "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n\n"

func TestV7TemplateFromRequestURL(t *testing.T) {
	files := map[string]string{}
	for _, field := range []string{"url", "path", "base_url"} {
		files[field+".py"] = flaskHead + "@app.errorhandler(404)\ndef f(e):\n" +
			"    t = '''<h3>%s</h3>''' % request." + field + "\n" +
			"    return render_template_string(t), 404  # WANT\n"
	}
	checkMarked(t, "python", templateRule, files)
}

func TestV8TemplateFromException(t *testing.T) {
	handler := func(template string) string {
		return flaskHead + "@app.route('/run')\ndef run():\n    try:\n        work()\n    except Exception as e:\n" +
			"        t = " + template + "\n        return render_template_string(t)  # WANT\n"
	}
	checkMarked(t, "python", templateRule, map[string]string{
		"percent.py": handler("'<h3>%s</h3>' % str(e)"),
		"fstring.py": handler("f'<h3>{e}</h3>'"),
	})
}

func TestV9TemplateVariablesAreSafe(t *testing.T) {
	checkMarked(t, "python", templateRule, map[string]string{
		"url.py": flaskHead + "@app.errorhandler(404)\ndef f(e):\n" +
			"    return render_template_string('<h3>{{ url }}</h3>', url=request.url), 404\n",
		"exception.py": flaskHead + "@app.route('/run')\ndef run():\n    try:\n        work()\n    except Exception as e:\n" +
			"        return render_template_string('{{ m }}', m=str(e))\n",
	})
}

func TestV10StoredCodeIsReported(t *testing.T) {
	t.Run("metadata", func(t *testing.T) {
		r, ok := ruleByID(t, storedCodeRule)
		if !ok {
			t.Fatalf("rule %s does not exist", storedCodeRule)
		}
		if r.Metadata.Severity != "high" || r.Metadata.Confidence != "MEDIUM" {
			t.Errorf("severity %q, confidence %q; want high, MEDIUM", r.Metadata.Severity, r.Metadata.Confidence)
		}
	})
	const username = "async function show(id) {\n  const user = await UserModel.findByPk(id);\n  let name = user.username;\n" +
		"  const code = name?.substring(2, name.length - 1);\n  name = eval(code); // WANT\n  return name;\n}\n"
	files := map[string]string{
		"username.js": username,
		"username.ts": strings.Replace(username, "show(id)", "show(id: number)", 1),
		"function.js": "async function run(id) {\n  const user = await UserModel.findByPk(id);\n  return new Function(user.code); // WANT\n}\n",
		"vm.js":       "const vm = require('vm');\nasync function run(id) {\n  const row = await Model.findByPk(id);\n  return vm.runInNewContext(row.code, {}); // WANT\n}\n",
	}
	// The query functions of the Markdown rule, see the assumptions of the spec.
	for _, fn := range []string{"query", "findOne", "findUnique", "findFirst", "findById", "findByPk", "findMany", "findAll"} {
		files["from_"+fn+".js"] = "async function run(arg) {\n  const row = await db." + fn + "(arg);\n  return eval(row.code); // WANT\n}\n"
	}
	for _, fn := range []string{"get", "all"} {
		files["from_prepare_"+fn+".js"] = "function run(id) {\n  const row = db.prepare('SELECT code FROM t WHERE id = ?')." + fn + "(id);\n  return eval(row.code); // WANT\n}\n"
	}
	checkMarked(t, "javascript", storedCodeRule, files)
}

func TestV11OtherEvalIsNotStoredCode(t *testing.T) {
	// Without this the checks below pass because there is no rule at all.
	if _, ok := ruleByID(t, storedCodeRule); !ok {
		t.Errorf("rule %s does not exist", storedCodeRule)
	}
	const user = "  const user = await UserModel.findByPk(id);\n"
	files := map[string]string{
		"constant.js":  "eval('1 + 1');\n",
		"parse.js":     "async function run(id) {\n" + user + "  return JSON.parse(user.settings);\n}\n",
		"stringify.js": "async function run(id) {\n" + user + "  return eval(JSON.stringify(user));\n}\n",
		// "Không làm": only data from a database query, not every variable.
		"variable.js": "function run(config) {\n  return eval(config.code);\n}\n",
	}
	checkMarked(t, "javascript", storedCodeRule, files)

	t.Run("request data is reported once", func(t *testing.T) {
		got := reported(t, "javascript", map[string]string{"request.js": "app.post('/calc', (req, res) => {\n  eval(req.body.expr);\n});\n"})["request.js"]
		if !slices.Equal(got[codeRule], []int{2}) || len(got[storedCodeRule]) != 0 {
			t.Errorf("%s on lines %v, %s on lines %v; want only the first, on line 2", codeRule, got[codeRule], storedCodeRule, got[storedCodeRule])
		}
	})
}
