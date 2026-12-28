package rules

import "testing"

// Spec: docs/specs/java-scan-and-missed-rules.md, examples added after review
// round 1. The helpers are in missed_rules_spec_test.go.

func TestV12TemplateFromBodyFieldNamedLikeAnErrorCode(t *testing.T) {
	files := map[string]string{}
	for _, field := range []string{"code", "errno", "status_code"} {
		files[field+".py"] = "import jinja2\nfrom fastapi import FastAPI\nfrom pydantic import BaseModel\n\napp = FastAPI()\n\n" +
			"class Item(BaseModel):\n    " + field + ": str\n\n" +
			"@app.post(\"/render\")\ndef render(item: Item):\n    return jinja2.Template(item." + field + ").render()  # WANT\n"
	}
	checkMarked(t, "python", templateRule, files)
}

func TestV13ExceptionCodeAndTypeAreSafe(t *testing.T) {
	files := map[string]string{}
	for name, value := range map[string]string{"code": "e.code", "errno": "e.errno", "type_name": "type(e).__name__"} {
		// The last line shows that the rule does look at this handler.
		files[name+".py"] = flaskHead + "@app.route('/run')\ndef run():\n    try:\n        work()\n    except Exception as e:\n" +
			"        render_template_string('<h3>%s</h3>' % " + value + ")\n" +
			"        return render_template_string('<h3>%s</h3>' % str(e))  # WANT\n"
	}
	checkMarked(t, "python", templateRule, files)
}

func TestV14TemplateFromExceptionInLongerTry(t *testing.T) {
	const (
		first    = "    except ValueError:\n        return 'bad value'\n"
		orElse   = "    else:\n        return 'done'\n"
		onFinish = "    finally:\n        cleanup()\n"
	)
	files := map[string]string{}
	for form, template := range map[string]string{"percent": "'<h3>%s</h3>' % str(e)", "fstring": "f'<h3>{e}</h3>'"} {
		for shape, parts := range map[string][2]string{
			"several_except": {first, ""},
			"else":           {"", orElse},
			"finally":        {"", onFinish},
			"all":            {first, orElse + onFinish},
		} {
			files[shape+"_"+form+".py"] = flaskHead + "@app.route('/run')\ndef run():\n    try:\n        work()\n" + parts[0] +
				"    except Exception as e:\n        t = " + template + "\n        return render_template_string(t)  # WANT\n" + parts[1]
		}
	}
	checkMarked(t, "python", templateRule, files)
}

func TestV15RequestQueryIsNotADatabaseQuery(t *testing.T) {
	checkMarked(t, "javascript", storedCodeRule, map[string]string{
		"c_req.js":    "app.get('/calc', (c) => {\n  return c.text(eval(c.req.query('expr')));\n});\n",
		"ctx_req.js":  "app.get('/calc', (ctx) => {\n  return ctx.text(eval(ctx.req.query('expr')));\n});\n",
		"req.js":      "function calc(req) {\n  return eval(req.query('expr'));\n}\n",
		"request.js":  "function calc(request) {\n  return eval(request.query('expr'));\n}\n",
		"this_req.js": "class Calc {\n  run() {\n    return eval(this.req.query('expr'));\n  }\n}\n",
	})
}

func TestV15DatabaseQueryIsStillReported(t *testing.T) {
	const sql = ".query('SELECT code FROM t WHERE id = 1');\n"
	files := map[string]string{
		"this_db.js": "class Calc {\n  async run() {\n    const row = await this.db" + sql + "    return eval(row.code); // WANT\n  }\n}\n",
	}
	for name, db := range map[string]string{"db": "db", "pool": "pool", "req_db": "req.db", "req_app_db": "req.app.db"} {
		files[name+".js"] = "async function run(req) {\n  const row = await " + db + sql + "  return eval(row.code); // WANT\n}\n"
	}
	checkMarked(t, "javascript", storedCodeRule, files)
}
