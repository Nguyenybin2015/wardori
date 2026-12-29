package rules

import (
	"slices"
	"strings"
	"testing"
)

// Every line that ends with "// WANT rule" or "# WANT rule" must be reported
// by that rule, and no other line by any rule that the file names.
func checkWanted(t *testing.T, language string, files map[string]string) {
	t.Helper()
	got := reported(t, language, files)
	for name, text := range files {
		want := map[string][]int{}
		for i, line := range strings.Split(text, "\n") {
			if _, rule, ok := strings.Cut(line, " WANT "); ok {
				want[rule] = append(want[rule], i+1)
			}
		}
		if len(want) == 0 {
			t.Fatalf("%s marks no line", name)
		}
		for rule, lines := range want {
			if !slices.Equal(got[name][rule], lines) {
				t.Errorf("%s: %s on lines %v, want %v", name, rule, got[name][rule], lines)
			}
		}
	}
}

func TestMissingCodeRulesReview1(t *testing.T) {
	checkWanted(t, "java", map[string]string{
		"Ldap.java": `import javax.naming.directory.*;
import javax.servlet.http.*;
class Ldap {
  void f(DirContext ctx, LdapTemplate ldap, HttpServletRequest r) throws Exception {
    ctx.search("ou=users", "(uid=" + LdapEncoder.nameEncode(r.getParameter("u")) + ")", sc); // WANT wdr-java-ldap-injection
    EqualsFilter f = new EqualsFilter("uid", r.getParameter("u"));
    ldap.search("ou=users", f.encode(), mapper);
    ctx.search("ou=users", new BasicAttributes("uid", r.getParameter("u")));
  }
}
`,
		"Command.java": `import java.util.*;
import javax.servlet.http.*;
class Command {
  void ping(HttpServletRequest r) throws Exception {
    List<String> cmd = new ArrayList<>();
    cmd.add("ping");
    cmd.add(r.getParameter("host"));
    new ProcessBuilder(cmd).start();
    Runtime.getRuntime().exec("report", new String[]{"TITLE=" + r.getParameter("t")});
    Runtime.getRuntime().exec("report", new String[]{r.getParameter("t")}); // WANT wdr-java-command-injection
  }
  void shell(HttpServletRequest r, boolean windows) throws Exception {
    List<String> cmd = new ArrayList<>();
    if (windows) {
      cmd.add("cmd.exe");
      cmd.add("/c");
    } else {
      cmd.add("sh");
      cmd.add("-c");
    }
    cmd.add("ping " + r.getParameter("host"));
    ProcessBuilder pb = new ProcessBuilder();
    pb.command(cmd); // WANT wdr-java-command-injection
  }
}
`,
	})
	checkWanted(t, "javascript", map[string]string{
		"ldap.js": `const ldap = require('ldapjs');
app.get('/', (req, res) => {
  const client = ldap.createClient({ url });
  client.search('ou=users', { filter: ldap.parseFilter('(uid=' + req.query.u + ')') }, cb); // WANT wdr-js-ldap-injection
  client.search('ou=users', { filter: buildFilter(req.query.u) }, cb); // WANT wdr-js-ldap-injection
  client.search('ou=users', { filter: '(uid=' + escapeLdapFilter(req.query.u) + ')' }, cb);
  client.search('ou=users', { filter: new ldap.EqualityFilter({ attribute: 'uid', value: req.query.u }) }, cb);
  index.search(req.query.q, { filter: 'genre = ' + req.query.g });
});
`,
		"where.js": `function find(n, u) {
  a({ $where: "this.stock > " + Number(n) });
  a({ $where: "this.stock > " + Number(n) + " && this.active" });
  a({ $where: "this.first + ' ' + this.last == 'Ann Lee'" });
  a({ $where: "this.a > 1 && " + "this.b < 2" });
  a({ $where: ` + "`this.a > ${ Number(n) } && this.b > ${Number.parseInt(n, 10)}`" + ` });
  a({ $where: function () { return this.a + "x" == this.b; } });
  a({ $where: "this.u == '" + u + "'" }); // WANT wdr-js-nosql-where
  a({ $where: ` + "`this.a > ${Number(n)} && this.u == '${u}'`" + ` }); // WANT wdr-js-nosql-where
  a({ $where: "this.a > " + Number(n) + " && this.u == " + JSON.stringify(u) }); // WANT wdr-js-nosql-where
}
`,
	})
	checkWanted(t, "python", map[string]string{
		"files.py": `import zipfile
from pathlib import Path

import ldap3
from flask import Flask, request

app = Flask(__name__)


@app.route("/", methods=["POST"])
def upload():
    archive = zipfile.ZipFile(request.files["f"])
    archive.open("data.csv")
    request.files["f"].open()
    doc = request.files["f"]
    doc.open()
    dest = Path("/data") / request.args["name"]
    dest.open()  # WANT wdr-py-path-traversal
    Path(request.args["name"]).open()  # WANT wdr-py-path-traversal
    return ""


@app.route("/people")
def people():
    with ldap3.Connection(server) as conn:
        conn.search("ou=users", "(uid=" + request.args["u"] + ")")  # WANT wdr-py-ldap-injection
    return ""
`,
	})
}
