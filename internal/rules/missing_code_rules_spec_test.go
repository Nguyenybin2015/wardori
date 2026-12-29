// Spec: docs/specs/missing-code-rules.md

package rules

import (
	"slices"
	"strings"
	"testing"
)

// checkMarkedRules scans the files once. Each rule under test must report
// exactly the lines that end with WANT and its ID. Other rules may report
// more, except where a line names them. An example of safe code always has a
// marked line with the same data, so it is not silent for another reason.
func checkMarkedRules(t *testing.T, language string, ruleIDs []string, files map[string]string) {
	t.Helper()
	got := reported(t, language, files)
	for name, text := range files {
		source := strings.Split(text, "\n")
		for _, id := range ruleIDs {
			for i, line := range source {
				_, mark, _ := strings.Cut(line, " WANT ")
				want := mark == id
				if slices.Contains(got[name][id], i+1) == want {
					continue
				}
				if want {
					t.Errorf("%s:%d: %s did not report: %s", name, i+1, id, strings.TrimSpace(line))
				} else {
					t.Errorf("%s:%d: %s reported safe code: %s", name, i+1, id, strings.TrimSpace(line))
				}
			}
		}
		for _, line := range source {
			if _, mark, ok := strings.Cut(line, " WANT "); ok && !slices.Contains(ruleIDs, mark) {
				t.Fatalf("%s: the mark %q is not a rule under test", name, mark)
			}
		}
	}
}

// checkRuleTable compares a new rule with its row in the table of the spec.
func checkRuleTable(t *testing.T, id, severity, confidence, cwe string) {
	t.Helper()
	r, ok := ruleByID(t, id)
	if !ok {
		t.Errorf("rule %s does not exist", id)
		return
	}
	if r.Metadata.Severity != severity || r.Metadata.Confidence != confidence || !slices.Equal(r.Metadata.CWE, []string{cwe}) {
		t.Errorf("%s: severity %q, confidence %q, CWE %q; want %q, %q, [%q]",
			id, r.Metadata.Severity, r.Metadata.Confidence, r.Metadata.CWE, severity, confidence, cwe)
	}
}

func TestR1JavaLDAPInjection(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-java-ldap-injection", "high", "HIGH", "CWE-90")
	checkMarkedRules(t, "java", []string{"wdr-java-ldap-injection"}, map[string]string{"R1.java": `import java.util.List;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.LdapTemplate;

class R1 {
    void dirContext(HttpServletRequest r, DirContext ctx, SearchControls sc) throws Exception {
        String f = "(uid=" + r.getParameter("u") + ")";
        ctx.search("ou=users", f, sc); // WANT wdr-java-ldap-injection
    }
    void initialDirContext(HttpServletRequest r, InitialDirContext ctx, SearchControls sc) throws Exception {
        String f = "(uid=" + r.getParameter("u") + ")";
        ctx.search("ou=users", f, sc); // WANT wdr-java-ldap-injection
    }
    List<String> template(HttpServletRequest r, LdapTemplate ldap, String base, AttributesMapper<String> mapper) {
        String f = "(uid=" + r.getParameter("u") + ")";
        return ldap.search(base, f, mapper); // WANT wdr-java-ldap-injection
    }
}
`})
}

func TestR2JavaLDAPSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-ldap-injection"}, map[string]string{"R2.java": `import com.example.catalog.ProductIndex;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.ESAPI;
import org.springframework.ldap.support.LdapEncoder;

class R2 {
    void control(HttpServletRequest r, DirContext ctx, SearchControls sc) throws Exception {
        String x = r.getParameter("u");
        ctx.search("ou=users", "(uid=" + x + ")", sc); // WANT wdr-java-ldap-injection
    }
    void arguments(HttpServletRequest r, DirContext ctx, SearchControls sc) throws Exception {
        ctx.search("ou=users", "(uid={0})", new Object[]{r.getParameter("u")}, sc);
    }
    void springEncoder(HttpServletRequest r, DirContext ctx, SearchControls sc) throws Exception {
        String x = r.getParameter("u");
        ctx.search("ou=users", "(uid=" + LdapEncoder.filterEncode(x) + ")", sc);
    }
    void esapiEncoder(HttpServletRequest r, DirContext ctx, SearchControls sc) throws Exception {
        String x = r.getParameter("u");
        ctx.search("ou=users", "(uid=" + ESAPI.encoder().encodeForLDAP(x) + ")", sc);
    }
    void otherType(HttpServletRequest r, ProductIndex index) {
        String x = r.getParameter("u");
        index.search(x);
    }
}
`})
}

func TestR3JavaXPathInjection(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-java-xpath-injection", "high", "HIGH", "CWE-643")
	checkMarkedRules(t, "java", []string{"wdr-java-xpath-injection"}, map[string]string{"R3.java": `import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import org.w3c.dom.Document;

class R3 {
    void evaluate(HttpServletRequest r, XPath xp, Document doc) throws Exception {
        xp.evaluate("//u[@n='" + r.getParameter("u") + "']", doc); // WANT wdr-java-xpath-injection
    }
    void compile(HttpServletRequest r, XPath xp) throws Exception {
        xp.compile("//u[@n='" + r.getParameter("u") + "']"); // WANT wdr-java-xpath-injection
    }
}
`})
}

func TestR4JavaXPathSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-xpath-injection"}, map[string]string{"R4.java": `import java.util.regex.Pattern;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import org.w3c.dom.Document;

class R4 {
    void control(HttpServletRequest r, XPath xp, Document doc) throws Exception {
        xp.evaluate("//u[@n=" + r.getParameter("u") + "]", doc); // WANT wdr-java-xpath-injection
    }
    void variable(XPath xp, Document doc) throws Exception {
        xp.evaluate("//u[@n=$n]", doc);
    }
    void regex(HttpServletRequest r) {
        Pattern.compile(r.getParameter("u"));
    }
    void number(HttpServletRequest r, XPath xp, Document doc) throws Exception {
        xp.evaluate("//u[@n=" + Integer.parseInt(r.getParameter("u")) + "]", doc);
    }
}
`})
}

func TestR5JavaRequestNames(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-path-traversal"}, map[string]string{"R5.java": `import java.io.FileInputStream;
import java.util.Enumeration;
import javax.servlet.http.HttpServletRequest;

class R5 {
    void parameterNames(HttpServletRequest r) throws Exception {
        Enumeration<String> n = r.getParameterNames();
        while (n.hasMoreElements()) {
            String s = n.nextElement();
            new FileInputStream("/d/" + s); // WANT wdr-java-path-traversal
        }
    }
    void headerNames(HttpServletRequest r) throws Exception {
        Enumeration<String> n = r.getHeaderNames();
        while (n.hasMoreElements()) {
            String s = n.nextElement();
            new FileInputStream("/d/" + s); // WANT wdr-java-path-traversal
        }
    }
}
`})
}

func TestR6JavaProcessBuilderCommand(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-command-injection"}, map[string]string{"R6.java": `import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

class R6 {
    void arguments(HttpServletRequest r) throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("sh", "-c", "echo " + r.getParameter("a")); // WANT wdr-java-command-injection
        pb.start();
    }
    void list(HttpServletRequest r) throws Exception {
        String x = r.getParameter("a");
        ProcessBuilder pb = new ProcessBuilder();
        List<String> a = new ArrayList<>();
        a.add("sh");
        a.add("-c");
        a.add("echo " + x);
        pb.command(a); // WANT wdr-java-command-injection
        pb.start();
    }
}
`})
}

func TestR7JavaCommandSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-command-injection"}, map[string]string{"R7.java": `import com.example.ui.Menu;
import javax.servlet.http.HttpServletRequest;

class R7 {
    void control(HttpServletRequest r) throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("sh", "-c", "echo " + r.getParameter("a")); // WANT wdr-java-command-injection
        pb.start();
    }
    void constant() throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("ls", "-l");
        pb.start();
    }
    void otherType(HttpServletRequest r, Menu menu) {
        menu.command(r.getParameter("a"));
    }
}
`})
}

func TestR8JavaRandomSessionValue(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-java-random-session-value", "medium", "MEDIUM", "CWE-338")
	checkMarkedRules(t, "java", []string{"wdr-java-random-session-value"}, map[string]string{"R8.java": `import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

class R8 {
    Cookie cookie() {
        Cookie c = new Cookie("rememberMe", Double.toString(Math.random())); // WANT wdr-java-random-session-value
        return c;
    }
    void session(HttpServletRequest r) {
        String k = Long.toString(new java.util.Random().nextLong());
        r.getSession().setAttribute("key", k); // WANT wdr-java-random-session-value
    }
}
`})
}

func TestR9JavaRandomSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-random-session-value"}, map[string]string{"R9.java": `import java.security.SecureRandom;
import java.util.Random;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ui.Model;

class R9 {
    void control(HttpServletRequest r) {
        String k = Long.toString(new Random().nextLong());
        r.getSession().setAttribute("key", k); // WANT wdr-java-random-session-value
    }
    Cookie secureCookie() {
        Cookie c = new Cookie("rememberMe", Long.toString(new SecureRandom().nextLong()));
        return c;
    }
    void secureSession(HttpServletRequest r) {
        String k = Long.toString(new SecureRandom().nextLong());
        r.getSession().setAttribute("key", k);
    }
    void dice(Model model) {
        int n = new Random().nextInt(6);
        model.addAttribute("dice", n);
    }
}
`})
}

func TestR10JavaCookieSetSecure(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "java", []string{"wdr-java-insecure-cookie"}, map[string]string{"R10.java": `import com.example.net.ClientConfig;
import javax.servlet.http.Cookie;

class R10 {
    void disabled(Cookie c) {
        c.setSecure(false); // WANT wdr-java-insecure-cookie
    }
    void enabled(Cookie c) {
        c.setSecure(true);
    }
    void otherType(ClientConfig config) {
        config.setSecure(false);
    }
}
`})
}

func TestR11PythonLDAPInjection(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-py-ldap-injection", "high", "HIGH", "CWE-90")
	checkMarkedRules(t, "python", []string{"wdr-py-ldap-injection"}, map[string]string{
		"r11_ldap3.py": `import ldap3
from flask import Flask, request

app = Flask(__name__)
server = ldap3.Server("ldap.example.com")


@app.route("/user")
def user():
    conn = ldap3.Connection(server)
    f = f"(uid={request.args.get('u')})"
    conn.search("ou=users", f, attributes=["cn"])  # WANT wdr-py-ldap-injection
    return "ok"
`,
		"r11_python_ldap.py": `import ldap
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    base = "ou=users"
    conn = ldap.initialize("ldap://ldap.example.com")
    f = f"(uid={request.args.get('u')})"
    conn.search_s(base, ldap.SCOPE_SUBTREE, f)  # WANT wdr-py-ldap-injection
    return "ok"
`,
	})
}

func TestR12PythonLDAPSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-ldap-injection"}, map[string]string{
		"r12_ldap3.py": `import re

import ldap3
import ldap3.utils.conv
from catalog import ProductIndex
from flask import Flask, request

app = Flask(__name__)
server = ldap3.Server("ldap.example.com")
index = ProductIndex()


@app.route("/control")
def control():
    conn = ldap3.Connection(server)
    x = request.args.get("u")
    f = f"(uid={x})"
    conn.search("ou=users", f, attributes=["cn"])  # WANT wdr-py-ldap-injection
    return "ok"


@app.route("/escaped")
def escaped():
    conn = ldap3.Connection(server)
    x = request.args.get("u")
    f = f"(uid={ldap3.utils.conv.escape_filter_chars(x)})"
    conn.search("ou=users", f, attributes=["cn"])
    return "ok"


@app.route("/regex")
def regex():
    x = request.args.get("u")
    f = f"(uid={x})"
    re.search("a", f)
    return "ok"


@app.route("/index")
def other_index():
    x = request.args.get("u")
    f = f"(uid={x})"
    index.search(f)
    return "ok"
`,
		"r12_python_ldap.py": `import ldap
import ldap.filter
from flask import Flask, request

app = Flask(__name__)


@app.route("/control")
def control():
    conn = ldap.initialize("ldap://ldap.example.com")
    x = request.args.get("u")
    f = f"(uid={x})"
    conn.search_s("ou=users", ldap.SCOPE_SUBTREE, f)  # WANT wdr-py-ldap-injection
    return "ok"


@app.route("/escaped")
def escaped():
    conn = ldap.initialize("ldap://ldap.example.com")
    x = request.args.get("u")
    f = f"(uid={ldap.filter.escape_filter_chars(x)})"
    conn.search_s("ou=users", ldap.SCOPE_SUBTREE, f)
    return "ok"
`,
	})
}

func TestR13PythonXPathInjection(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-py-xpath-injection", "high", "HIGH", "CWE-643")
	checkMarkedRules(t, "python", []string{"wdr-py-xpath-injection"}, map[string]string{"r13.py": `import lxml.etree
from flask import Flask, request

app = Flask(__name__)
root = lxml.etree.parse("users.xml").getroot()


@app.route("/method")
def method():
    root.xpath("//u[@n='" + request.args["u"] + "']")  # WANT wdr-py-xpath-injection
    return "ok"


@app.route("/compiled")
def compiled():
    q = "//u[@n='" + request.args["u"] + "']"
    find = lxml.etree.XPath(q)  # WANT wdr-py-xpath-injection
    find(root)
    return "ok"
`})
}

func TestR14PythonXPathVariable(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-xpath-injection"}, map[string]string{"r14.py": `import lxml.etree
from flask import Flask, request

app = Flask(__name__)
root = lxml.etree.parse("users.xml").getroot()


@app.route("/control")
def control():
    root.xpath("//u[@n=" + request.args["u"] + "]")  # WANT wdr-py-xpath-injection
    return "ok"


@app.route("/variable")
def variable():
    root.xpath("//u[@n=$n]", n=request.args["u"])
    return "ok"
`})
}

func TestR15PythonPathSinks(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-path-traversal"}, map[string]string{"r15.py": `import codecs
import pathlib

from flask import Flask, request

app = Flask(__name__)


@app.route("/codecs")
def with_codecs():
    codecs.open(f"/d/{request.args['f']}", "r", "utf-8")  # WANT wdr-py-path-traversal
    return "ok"


@app.route("/pathlib")
def with_pathlib():
    (pathlib.Path("/d") / request.args["f"]).open()  # WANT wdr-py-path-traversal
    return "ok"
`})
}

func TestR16PythonPathSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-path-traversal"}, map[string]string{"r16.py": `import codecs
import pathlib
from pathlib import Path

import werkzeug.utils
from flask import Flask, request

app = Flask(__name__)


@app.route("/control-codecs")
def control_codecs():
    x = request.args["f"]
    codecs.open(f"/d/{x}", "r", "utf-8")  # WANT wdr-py-path-traversal
    return "ok"


@app.route("/control-pathlib")
def control_pathlib():
    x = request.args["f"]
    (pathlib.Path("/d") / x).open()  # WANT wdr-py-path-traversal
    return "ok"


@app.route("/constant")
def constant():
    codecs.open("/d/a.txt")
    Path("/d/a").open()
    return "ok"


@app.route("/secure-codecs")
def secure_codecs():
    x = request.args["f"]
    codecs.open(f"/d/{werkzeug.utils.secure_filename(x)}", "r", "utf-8")
    return "ok"


@app.route("/secure-pathlib")
def secure_pathlib():
    x = request.args["f"]
    (pathlib.Path("/d") / werkzeug.utils.secure_filename(x)).open()
    return "ok"
`})
}

func TestR17PythonResponseBuiltInSteps(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-xss-response"}, map[string]string{"r17.py": `from flask import Flask, request

app = Flask(__name__)


@app.route("/markup")
def markup():
    out = ""
    out += f"<p>{request.args.get('n')}</p>"  # WANT wdr-py-xss-response
    return out


@app.route("/text")
def text():
    out = ""
    out += "Hi " + request.args.get("n")  # WANT wdr-py-xss-response
    return out
`})
}

func TestR18PythonResponseSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-xss-response"}, map[string]string{
		"r18_flask.py": `import markupsafe
from flask import Flask, request

app = Flask(__name__)


@app.route("/control")
def control():
    out = ""
    out += f"<p>{request.args['n']}</p>"  # WANT wdr-py-xss-response
    return out


@app.route("/escaped-markup")
def escaped_markup():
    x = request.args.get("n")
    out = ""
    out += f"<p>{markupsafe.escape(x)}</p>"
    return out


@app.route("/escaped-text")
def escaped_text():
    x = request.args.get("n")
    out = ""
    out += "Hi " + markupsafe.escape(x)
    return out


@app.route("/log")
def other_variable():
    log = ""
    out = "done"
    log += request.args["n"]
    print(log)
    return out
`,
		// The control uses a sink the rule already knows, with the same data.
		"r18_fastapi.py": `from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/control")
def control(request: Request):
    page = "<p>" + request.query_params.get("n") + "</p>"
    return HTMLResponse(page)  # WANT wdr-py-xss-response


@app.get("/text")
def text(request: Request):
    out = ""
    out += "Hi " + request.query_params.get("n")
    return out
`,
	})
}

func TestR19PythonRandomSessionValue(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-py-random-session-value", "medium", "MEDIUM", "CWE-338")
	checkMarkedRules(t, "python", []string{"wdr-py-random-session-value"}, map[string]string{"r19.py": `import random

from flask import Flask, make_response, session

app = Flask(__name__)


@app.route("/session")
def in_session():
    session["key"] = str(random.random())  # WANT wdr-py-random-session-value
    return "ok"


@app.route("/cookie")
def in_cookie():
    resp = make_response("ok")
    resp.set_cookie("rememberMe", str(random.getrandbits(32)))  # WANT wdr-py-random-session-value
    return resp
`})
}

func TestR20PythonRandomSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-random-session-value"}, map[string]string{"r20.py": `import random
import secrets

from flask import Flask, session

app = Flask(__name__)


@app.route("/control")
def control():
    session["n"] = str(random.random())  # WANT wdr-py-random-session-value
    return "ok"


@app.route("/secrets")
def from_secrets():
    session["key"] = secrets.token_hex()
    return "ok"


@app.route("/system")
def from_system():
    session["n"] = random.SystemRandom().random()
    return "ok"


@app.route("/data")
def in_data():
    data = {}
    data["n"] = random.random()
    return data
`})
}

func TestR21PythonCookieSecureFlag(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "python", []string{"wdr-py-cookie-flag-disabled"}, map[string]string{"r21.py": `from flask import make_response


def disabled(v):
    resp = make_response("ok")
    resp.set_cookie("a", v, secure=False)  # WANT wdr-py-cookie-flag-disabled
    return resp


def unset(v):
    resp = make_response("ok")
    resp.set_cookie("theme", v)
    return resp
`})
}

func TestR22JavaScriptWhere(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-js-nosql-where", "high", "MEDIUM", "CWE-943")
	javascript := "function allocations(db, userId) {\n" +
		"  return db.collection('a').find({ $where: `this.u == ${userId}` }); // WANT wdr-js-nosql-where\n" +
		"}\n\n" +
		"function criteria(u) {\n" +
		"  return { $where: \"this.u == '\" + u + \"'\" }; // WANT wdr-js-nosql-where\n" +
		"}\n\n" +
		"function criteriaOnLines(u) {\n" +
		"  return {\n" +
		"    active: true,\n" +
		"    $where: \"this.u == '\" + u + \"'\" // WANT wdr-js-nosql-where\n" +
		"  };\n" +
		"}\n\n" +
		"module.exports = { allocations, criteria, criteriaOnLines };\n"
	typescript := strings.NewReplacer(
		"(db, userId)", "(db: Db, userId: string)",
		"(u)", "(u: string)",
		"module.exports =", "export",
	).Replace(javascript)
	checkMarkedRules(t, "javascript", []string{"wdr-js-nosql-where"}, map[string]string{
		"r22.js": javascript,
		"r22.ts": "import { Db } from 'mongodb';\n\n" + typescript,
	})
}

func TestR23JavaScriptWhereSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "javascript", []string{"wdr-js-nosql-where"}, map[string]string{"r23.js": "" +
		"function control(db, n) {\n" +
		"  return db.collection('a').find({ $where: `this.n == ${n}` }); // WANT wdr-js-nosql-where\n" +
		"}\n\n" +
		"function constant(db) {\n" +
		"  return db.collection('a').find({ $where: \"this.a == this.b\" });\n" +
		"}\n\n" +
		"function number(db, n) {\n" +
		"  return db.collection('a').find({ $where: `this.n == ${parseInt(n, 10)}` });\n" +
		"}\n\n" +
		"function callback(db) {\n" +
		"  return db.collection('a').find({ $where: function () { return this.a > 1; } });\n" +
		"}\n\n" +
		"module.exports = { control, constant, number, callback };\n"})
}

func TestR24JavaScriptLDAPAndXPathInjection(t *testing.T) {
	t.Parallel()
	checkRuleTable(t, "wdr-js-ldap-injection", "high", "HIGH", "CWE-90")
	checkRuleTable(t, "wdr-js-xpath-injection", "high", "HIGH", "CWE-643")
	checkMarkedRules(t, "javascript", []string{"wdr-js-ldap-injection", "wdr-js-xpath-injection"}, map[string]string{
		"r24_ldap.js": `const express = require('express');
const ldap = require('ldapjs');

const app = express();
const client = ldap.createClient({ url: 'ldap://ldap.example.com' });

app.get('/user', (req, res) => {
  const cb = (err) => res.send(err ? 'error' : 'ok');
  client.search("ou=users", { filter: "(uid=" + req.query.u + ")", scope: "sub" }, cb); // WANT wdr-js-ldap-injection
});
`,
		"r24_xpath.js": `const fs = require('fs');
const express = require('express');
const xpath = require('xpath');
const { DOMParser } = require('@xmldom/xmldom');

const app = express();
const doc = new DOMParser().parseFromString(fs.readFileSync('users.xml', 'utf8'), 'text/xml');

app.get('/user', (req, res) => {
  const nodes = xpath.select("//u[@n='" + req.query.u + "']", doc); // WANT wdr-js-xpath-injection
  res.json({ count: nodes.length });
});
`,
	})
}

func TestR25JavaScriptLDAPAndXPathSafe(t *testing.T) {
	t.Parallel()
	checkMarkedRules(t, "javascript", []string{"wdr-js-ldap-injection", "wdr-js-xpath-injection"}, map[string]string{
		"r25_ldap.js": `const express = require('express');
const ldap = require('ldapjs');
const { EqualityFilter } = require('ldapjs');
const { Client } = require('@elastic/elasticsearch');

const app = express();
const client = ldap.createClient({ url: 'ldap://ldap.example.com' });
const esClient = new Client({ node: 'http://localhost:9200' });

app.get('/control', (req, res) => {
  const cb = (err) => res.send(err ? 'error' : 'ok');
  client.search("ou=users", { filter: "(uid=" + req.query.u + ")", scope: "sub" }, cb); // WANT wdr-js-ldap-injection
});

app.get('/filter', (req, res) => {
  const cb = (err) => res.send(err ? 'error' : 'ok');
  client.search("ou=users", { filter: new EqualityFilter({ attribute: "uid", value: req.query.u }) }, cb);
});

app.get('/elastic', async (req, res) => {
  const found = await esClient.search({ index: "a", q: req.query.u });
  res.json({ total: found.hits.total });
});
`,
		"r25_xpath.js": `const fs = require('fs');
const express = require('express');
const xpath = require('xpath');
const { DOMParser } = require('@xmldom/xmldom');

const app = express();
const doc = new DOMParser().parseFromString(fs.readFileSync('users.xml', 'utf8'), 'text/xml');

app.get('/control', (req, res) => {
  const nodes = xpath.select("//u[@n='" + req.query.u + "']", doc); // WANT wdr-js-xpath-injection
  res.json({ count: nodes.length });
});

app.get('/constant', (req, res) => {
  const nodes = xpath.select("//u", doc);
  res.json({ count: nodes.length });
});
`,
	})
}
