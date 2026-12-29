package rules

import "testing"

func TestMissingCodeRulesReview2(t *testing.T) {
	checkWanted(t, "java", map[string]string{
		"Command.java": `import java.util.*;
import javax.servlet.http.*;
class Command {
  void array(HttpServletRequest r) throws Exception {
    Runtime.getRuntime().exec(new String[]{"sh", "-c", "DIR=" + r.getParameter("d") + "; ls $DIR"}); // WANT wdr-java-command-injection
    Runtime.getRuntime().exec(new String[]{"sh", "-c", "DIR=" + r.getParameter("d")}); // WANT wdr-java-command-injection
    Runtime.getRuntime().exec(new String[]{"sh", "-c", "DIR=" + r.getParameter("d")}, new String[]{"A=1"}); // WANT wdr-java-command-injection
    Runtime.getRuntime().exec("report", new String[]{"LD_PRELOAD=" + r.getParameter("t")}); // WANT wdr-java-command-injection
    Runtime.getRuntime().exec("report", new String[]{"PATH=" + r.getParameter("t")}); // WANT wdr-java-command-injection
    Runtime.getRuntime().exec("report", new String[]{"TITLE=" + r.getParameter("t"), "LANG=C"});
  }
  void powershell(HttpServletRequest r) throws Exception {
    List<String> c = new ArrayList<>();
    c.add("powershell.exe");
    c.add("-Command");
    c.add(r.getParameter("a"));
    new ProcessBuilder(c).start(); // WANT wdr-java-command-injection
  }
  void zsh(HttpServletRequest r) throws Exception {
    List<String> c = new ArrayList<>();
    c.add("/usr/local/bin/zsh");
    c.add("-c");
    c.add(r.getParameter("a"));
    new ProcessBuilder(c).start(); // WANT wdr-java-command-injection
  }
  void windows(HttpServletRequest r) throws Exception {
    List<String> c = new ArrayList<>();
    c.add("C:\\Windows\\System32\\cmd.exe");
    c.add("/c");
    c.add(r.getParameter("a"));
    new ProcessBuilder(c).start(); // WANT wdr-java-command-injection
  }
  void python(HttpServletRequest r) throws Exception {
    List<String> c = new ArrayList<>();
    c.add("python3");
    c.add("-c");
    c.add(r.getParameter("a"));
    new ProcessBuilder(c).start(); // WANT wdr-java-command-injection
  }
  void git(HttpServletRequest r) throws Exception {
    List<String> c = new ArrayList<>();
    c.add("/usr/bin/convert");
    c.add(r.getParameter("a"));
    new ProcessBuilder(c).start();
  }
}
`,
		"Ldap.java": `import javax.servlet.http.*;
class Ldap {
  void f(LdapTemplate ldap, HttpServletRequest r) {
    ldap.search("ou=users", new HardcodedFilter("(uid=" + r.getParameter("u") + ")").encode(), mapper); // WANT wdr-java-ldap-injection
    ldap.search("ou=users", new LikeFilter("uid", r.getParameter("u")).encode(), mapper);
  }
}
`,
	})
	checkWanted(t, "python", map[string]string{"files.py": `from pathlib import Path

from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def show():
    dest = (Path("/data") / request.args["name"]).resolve()
    dest.open()  # WANT wdr-py-path-traversal
    return ""
`})
}
