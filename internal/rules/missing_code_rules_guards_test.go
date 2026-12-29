package rules

import (
	"slices"
	"testing"
)

// Safe code from real projects that the new sources and sinks reported.
func TestMissingCodeRulesGuards(t *testing.T) {
	java := reported(t, "java", map[string]string{"Tokens.java": `import java.security.SecureRandom;
import java.util.Random;
import javax.servlet.http.*;

class Tokens {
  private static final Random SHARED = new Random();

  void strong(HttpServletResponse res) throws Exception {
    Random generator = SecureRandom.getInstance("SHA1PRNG");
    res.addCookie(new Cookie("rememberMe", Long.toString(generator.nextLong())));
    res.addCookie(new Cookie("rememberMe", next(generator)));
  }

  String next(Random generator) {
    byte[] bytes = new byte[16];
    generator.nextBytes(bytes);
    return encode(bytes);
  }

  void weak(HttpServletResponse res) {
    Random generator = new Random();
    res.addCookie(new Cookie("rememberMe", Long.toString(generator.nextLong())));
    byte[] bytes = new byte[16];
    generator.nextBytes(bytes);
    res.addCookie(new Cookie("rememberMe", encode(bytes)));
    res.addCookie(new Cookie("rememberMe", Long.toString(SHARED.nextLong())));
  }
}
`})
	if got := java["Tokens.java"]["wdr-java-random-session-value"]; !slices.Equal(got, []int{22, 25, 26}) {
		t.Errorf("Tokens.java: lines %v, want [22 25 26]", got)
	}
	python := reported(t, "python", map[string]string{"upload.py": `from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/data")


@app.route("/a", methods=["POST"])
def by_name():
    dest = BASE.joinpath(Path(request.files["f"].filename).name)
    with dest.open("wb") as out:
        pass
    dest = BASE / f"{Path(request.files['f'].filename).stem}.zip"
    with dest.open("wb") as out:
        pass
    return ""


@app.route("/b", methods=["POST"])
def by_parent():
    dest = BASE / request.args["name"]
    if dest.absolute().parent != BASE:
        abort(400)
    with dest.open("wb") as out:
        pass
    return ""


@app.route("/c", methods=["POST"])
def by_parent_raise():
    dest = BASE / request.args["name"]
    if dest.resolve().parent != BASE.resolve():
        raise ValueError("name")
    with dest.open("wb") as out:
        pass
    return ""


@app.route("/d", methods=["POST"])
def unchecked():
    dest = BASE / request.args["name"]
    if dest.suffix != ".zip":
        raise ValueError("name")
    with dest.open("wb") as out:
        pass
    return ""
`})
	if got := python["upload.py"]["wdr-py-path-traversal"]; !slices.Equal(got, []int{45}) {
		t.Errorf("upload.py: lines %v, want [45]", got)
	}
}
