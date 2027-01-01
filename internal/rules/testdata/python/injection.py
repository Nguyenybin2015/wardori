import json
import os
import pickle
import shlex
import subprocess

import requests
import httpx
from flask import Flask, request, make_response, redirect, render_template_string, send_file, url_for
from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse, HTMLResponse
from django.http import HttpResponse, HttpResponseRedirect
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme
from jinja2 import Environment
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment
from lxml import etree
from markupsafe import escape
from sqlalchemy import text
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()


@app.route("/users")
def users():
    name = request.args.get("name")
    # ruleid: wdr-py-sql-injection
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ruleid: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: wdr-py-sql-injection
    db.session.execute(text("SELECT * FROM users WHERE name = '" + name + "'"))
    # ok: wdr-py-sql-injection
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    # ok: wdr-py-sql-injection
    db.session.execute(text("SELECT * FROM users WHERE name = :n"), {"n": name})
    # ok: wdr-py-sql-injection
    cur.execute("SELECT * FROM users LIMIT %d" % int(request.args["n"]))
    order = request.args.get("order")
    if order not in COLUMNS:
        abort(400)
    # ok: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM users ORDER BY {order}")


def lookup(value):
    # ruleid: wdr-py-sql-injection
    return cur.execute("SELECT * FROM t WHERE v = '" + value + "'")


def django_view(request):
    # ruleid: wdr-py-sql-injection
    User.objects.raw("SELECT * FROM auth_user WHERE id = " + request.GET["id"])
    # ok: wdr-py-sql-injection
    User.objects.raw("SELECT * FROM auth_user WHERE id = %s", [request.GET["id"]])
    return lookup(request.POST["v"])


@api.get("/items/{name}")
async def items(name: str, limit: int, page: int = 1, conn=Depends(get_conn)):
    # ruleid: wdr-py-sql-injection
    conn.execute(f"SELECT * FROM items WHERE name = '{name}'")
    # ok: wdr-py-sql-injection
    conn.execute(f"SELECT * FROM items LIMIT {limit} OFFSET {page}")


@app.route("/u/<int:uid>")
def user(uid):
    # ok: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")


@app.route("/ping")
def ping():
    host = request.args["host"]
    # ruleid: wdr-py-command-injection
    os.system("ping -c 1 " + host)
    # ruleid: wdr-py-command-injection
    subprocess.run(f"ping {host}", shell=True)
    # ruleid: wdr-py-command-injection
    subprocess.check_output(["sh", "-c", "ping " + host])
    # ok: wdr-py-command-injection
    subprocess.run(["ping", "-c", "1", host])
    # ok: wdr-py-command-injection
    os.system("ping -c 1 " + shlex.quote(host))


@app.route("/file/<path:name>")
def files(name):
    # ruleid: wdr-py-path-traversal
    open("/data/" + request.args["name"])
    # ruleid: wdr-py-path-traversal
    send_file(os.path.join("/data", name))
    # ok: wdr-py-path-traversal
    open(os.path.join("/data", secure_filename(name)))
    full = os.path.realpath(os.path.join("/data", name))
    if not full.startswith("/data/"):
        abort(403)
    # ok: wdr-py-path-traversal
    return send_file(full)


@app.route("/proxy")
def proxy():
    # ruleid: wdr-py-ssrf
    requests.get(request.args["url"])
    host = request.args["host"]
    # ruleid: wdr-py-ssrf
    httpx.get(f"https://{host}/status")
    with httpx.Client() as client:
        # ruleid: wdr-py-ssrf
        client.get(request.args["url"])
    # ok: wdr-py-ssrf
    requests.get(f"https://api.example.com/users/{host}")
    # ok: wdr-py-ssrf
    requests.get("https://api.example.com/users/" + host)
    # ok: wdr-py-ssrf
    requests.get("https://api.example.com/users", params={"q": host})
    # ok: wdr-py-ssrf
    requests.get(f"{settings.API_URL}/users/{host}")


@app.route("/hello")
def hello():
    name = request.args.get("name")
    # ruleid: wdr-py-xss-response
    make_response("<h1>" + name + "</h1>")
    # ok: wdr-py-xss-response
    make_response("<h1>" + str(escape(name)) + "</h1>")
    if name == "x":
        # ok: wdr-py-xss-response
        return f"<h1>{escape(name)}</h1>"
    # ruleid: wdr-py-xss-response
    return f"<h1>Hello {name}</h1>"


def hello_django(request):
    # ok: wdr-py-xss-response
    a = HttpResponse(format_html("<b>{}</b>", request.GET["q"]))
    # ok: wdr-py-xss-response
    b = HttpResponse(request.body, content_type="application/json")
    # ruleid: wdr-py-xss-response
    return HttpResponse("<b>%s</b>" % request.GET["q"])


@app.route("/go")
def go():
    target = request.args.get("next")
    # ok: wdr-py-open-redirect
    redirect(url_for("user", uid=target))
    # ok: wdr-py-open-redirect
    redirect("/users/" + target)
    if url_has_allowed_host_and_scheme(target, allowed_hosts=None):
        # ok: wdr-py-open-redirect
        return redirect(target)
    # ruleid: wdr-py-open-redirect
    return redirect(target)


@app.route("/load", methods=["POST"])
def load():
    # ruleid: wdr-py-unsafe-deserialization
    pickle.loads(request.data)
    # ok: wdr-py-unsafe-deserialization
    json.loads(request.data)
    # ok: wdr-py-unsafe-deserialization
    pickle.loads(open("model.bin", "rb").read())
    # ruleid: wdr-py-code-injection
    eval(request.form["expr"])
    # ok: wdr-py-code-injection
    ast.literal_eval(request.form["expr"])
    # ok: wdr-py-code-injection
    eval("1 + 1")
    # ruleid: wdr-py-template-injection
    render_template_string("<p>Hi " + request.form["name"] + "</p>")
    # ok: wdr-py-template-injection
    render_template_string("<p>Hi {{ name }}</p>", name=request.form["name"])


@app.route("/login", methods=["POST"])
def login():
    body = request.get_json()
    # ruleid: wdr-py-nosql-injection
    db.users.find_one({"email": body["email"], "password": body["password"]})
    # ruleid: wdr-py-nosql-injection
    db.users.find(request.json)
    # ok: wdr-py-nosql-injection
    db.users.find_one({"email": str(body["email"])})
    # ok: wdr-py-nosql-injection
    "abc".find(body["needle"])


# ruleid: wdr-py-xxe
unsafe_parser = etree.XMLParser(resolve_entities=True)
# ok: wdr-py-xxe
safe_parser = etree.XMLParser(resolve_entities=False, no_network=True)


class SearchView(View):
    # A handler called get must not hide QueryDict.get.
    def get(self, request):
        q = request.GET.get("q", "")
        # ruleid: wdr-py-sql-injection
        cursor.execute("SELECT * FROM t WHERE a = '%s'" % q)
        # ok: wdr-py-sql-injection
        command.execute(q)
        doc = Document.objects.get(slug=q)
        # ok: wdr-py-path-traversal
        open(doc.path)
        # ok: wdr-py-ssrf
        requests.get(f"{self.base_url}/search/{q}")


@app.get("/sorted")
def sorted_list():
    sort = request.args.get("sort", "id")
    direction = request.args.get("dir", "asc").lower()
    if sort not in COLUMNS or direction not in ("asc", "desc"):
        abort(400)
    # ok: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM notes ORDER BY {sort} {direction.upper()}")
    q = request.args["q"]
    # ruleid: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM notes WHERE q = '{q}' ORDER BY {sort}")


@app.get("/sorted-badly")
def sorted_badly():
    sort = request.args.get("sort", "id")
    direction = request.args.get("dir", "asc")
    # Lets a bad column through when the direction is good.
    if sort not in COLUMNS and direction not in ("asc", "desc"):
        abort(400)
    # ruleid: wdr-py-sql-injection
    cur.execute(f"SELECT * FROM notes ORDER BY {sort}")


@app.patch("/me")
def patch_me():
    data = request.get_json(silent=True)
    allowed = {r["name"] for r in cur.execute("PRAGMA table_info(users)")} - PROTECTED
    unknown = sorted(set(data) - allowed)
    if unknown:
        abort(400, description="unknown fields")
    sets = ", ".join(f'"{k}" = ?' for k in data)
    # ok: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {sets} WHERE id = ?", (*data.values(), 1))
    values = ", ".join(f"{k} = '{data[k]}'" for k in data)
    # ruleid: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {values}")


@app.patch("/you")
def patch_you():
    data = request.get_json()
    rejected = sorted(k for k in data if k not in EDITABLE)
    if rejected:
        return jsonify(error="unknown fields"), 400
    sets = ", ".join(f'"{k}" = ?' for k in data)
    # ok: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {sets} WHERE id = ?", (*data.values(), 1))
    pairs = ", ".join(f"{k} = '{v}'" for k, v in data.items())
    # ruleid: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {pairs}")


@app.patch("/them")
def patch_them():
    data = request.get_json()
    unknown = set(data) - EDITABLE
    if unknown:
        app.logger.warning("unknown fields")
    sets = ", ".join(f'"{k}" = ?' for k in data)
    # ruleid: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {sets} WHERE id = ?", (*data.values(), 1))


sandbox = SandboxedEnvironment(autoescape=True)
plain = Environment(autoescape=True)


@app.post("/mail")
def mail():
    source = request.json["template"]
    # ok: wdr-py-template-injection
    sandbox.from_string(source).render()
    # ok: wdr-py-template-injection
    ImmutableSandboxedEnvironment().from_string(source).render()
    # ruleid: wdr-py-template-injection
    plain.from_string(source).render()
    # ruleid: wdr-py-template-injection
    Environment().from_string(source).render()


@app.patch("/listed")
def patch_listed():
    data = request.get_json()
    bad = [k for k in data if k not in EDITABLE]
    if bad:
        abort(400)
    cols = list(data)
    sets = ", ".join(f'"{c}" = ?' for c in cols)
    # ok: wdr-py-sql-injection
    cur.execute(f"UPDATE users SET {sets} WHERE id = ?", [data[c] for c in cols])


@app.post("/upload")
def upload():
    folder = os.path.realpath(os.path.join(ROOT, request.form["folder"]))
    # ruleid: wdr-py-path-traversal
    os.listdir(folder)
    if os.path.commonpath([ROOT, folder]) != ROOT:
        abort(400)
    # ok: wdr-py-path-traversal
    os.listdir(folder)
    name = request.form["name"]
    # ruleid: wdr-py-path-traversal
    open(os.path.join(folder, name))
    if name in (".", "..") or "/" in name:
        return jsonify(error="bad name"), 400
    # ok: wdr-py-path-traversal
    open(os.path.join(folder, name))
    other = request.form["other"]
    if not _plain_name(other):
        abort(400)
    # ok: wdr-py-path-traversal
    open(os.path.join(folder, other))
    third = request.form["third"]
    if not has_permission(third):
        abort(400)
    # ruleid: wdr-py-path-traversal
    open(os.path.join(folder, third))


def local_path(target):
    if not target.startswith("/") or target.startswith("//") or "\\" in target or not target.isprintable():
        return "/"
    return target


@app.route("/back")
def back():
    # ok: wdr-py-open-redirect
    a = redirect(local_path(request.args.get("next", "/")))
    target = request.args.get("next", "/")
    # Browsers read /\evil.example as //evil.example.
    if not target.startswith("/") or target.startswith("//"):
        target = "/"
    # ruleid: wdr-py-open-redirect
    b = redirect(target)
    target = request.args.get("next", "/")
    if not target.startswith("/") or target.startswith("//") or "\\" in target or not target.isprintable():
        target = "/"
    # ok: wdr-py-open-redirect
    return redirect(target)


@app.route("/fetch")
def fetch():
    session = requests.Session()
    session.mount("https://", PinnedAdapter())
    # ok: wdr-py-ssrf
    session.get(request.args["url"])
    plain_session = requests.Session()
    # ruleid: wdr-py-ssrf
    plain_session.get(request.args["url"])


@app.route("/helper-check")
def helper_check():
    target = request.args.get("next")
    if target and _allow_redirect(target):
        # ok: wdr-py-open-redirect
        return redirect(target)
    if target and safe_for_redirect(target):
        # ok: wdr-py-open-redirect
        return redirect(target)
    if target and log_redirect(target):
        # ruleid: wdr-py-open-redirect
        return redirect(target)
    url = url_for("home")
    url += request.args.get("query")
    # ok: wdr-py-open-redirect
    a = redirect(url)
    url = request.args.get("base")
    url += "?page=1"
    # ruleid: wdr-py-open-redirect
    return redirect(url)


def helper_check_else(request):
    target = request.GET.get("next")
    if target and safe_for_redirect(target):
        log(target)
    else:
        target = "/"
    # ok: wdr-py-open-redirect
    a = HttpResponseRedirect(target)
    # ok: wdr-py-open-redirect
    b = HttpResponseRedirect(request.get_full_path())
    # ok: wdr-py-open-redirect
    c = HttpResponseRedirect(Page.objects.get(pk=request.GET["id"]).get_absolute_url())
    again = request.path
    again += "?" + request.GET["query"]
    # ok: wdr-py-open-redirect
    d = HttpResponseRedirect(again)
    # ruleid: wdr-py-open-redirect
    return HttpResponseRedirect(request.GET["next"])


def two_checks(value):
    if not value or any(ord(c) < 32 or c == "\\" for c in value):
        return "/"
    parts = urlsplit(value)
    if parts.netloc or not value.startswith("/") or value.startswith("//"):
        return "/"
    return value


def forgets_tabs(value):
    if not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    return value


@app.route("/two-checks")
def go_two_checks():
    # ok: wdr-py-open-redirect
    a = redirect(two_checks(request.args.get("next")))
    # Browsers drop the tab in /<tab>/evil.example.
    # ruleid: wdr-py-open-redirect
    return redirect(forgets_tabs(request.args.get("next")))


@app.route("/maybe-json", methods=["POST"])
def maybe_json():
    url = request.json and request.json["url"]
    # ruleid: wdr-py-ssrf
    requests.get(url)
    same = request.json["url"] == "x"
    # ok: wdr-py-ssrf
    return requests.get(same)


def looks_at_host(value):
    if not value.startswith("/") or value.startswith(("//", "/\\")):
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    return value


@app.route("/looks-at-host")
def go_looks_at_host():
    # ok: wdr-py-open-redirect
    return redirect(looks_at_host(request.args.get("next")))


@app.route("/lists", methods=["POST"])
def lists():
    data = request.get_json()
    a = data.get("a")
    if not isinstance(a, list) or not all(isinstance(c, str) and c in COLUMNS for c in a):
        abort(400, "unknown column")
    # ok: wdr-py-sql-injection
    db.execute("SELECT %s FROM t" % ", ".join(a))
    b = data.get("b")
    if any(c not in COLUMNS for c in b):
        return "unknown column", 400
    # ok: wdr-py-sql-injection
    db.execute(f"SELECT {', '.join(dict.fromkeys(b))} FROM t")
    c = data.get("c")
    if not all(isinstance(x, str) for x in c):
        abort(400)
    # ruleid: wdr-py-sql-injection
    db.execute("SELECT %s FROM t" % ", ".join(c))


@app.route("/archive")
def archive():
    root = os.path.realpath("uploads")
    target = os.path.realpath(os.path.join(root, request.args["folder"]))
    # ruleid: wdr-py-path-traversal
    open(target)
    if target == root or os.path.commonpath([root, target]) != root:
        abort(400)
    # ok: wdr-py-path-traversal
    return open(target)


@app.route("/placeholders", methods=["POST"])
def placeholders():
    ids = request.get_json()
    marks = ",".join("?" * len(ids))
    # ok: wdr-py-sql-injection
    db.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)
    # ruleid: wdr-py-sql-injection
    db.execute(f"SELECT * FROM t WHERE id IN ({ids})")


ONE_SLASH = re.compile(r"/(?![/\\])[^\\\x00-\x1f\x7f]*")
WORDS = re.compile(r"^/[\w-]+(/[\w-]+)*$")
ANY_PATH = re.compile(r"^/[\w/-]*$")


def one_slash(value):
    if ONE_SLASH.fullmatch(value):
        return value
    return "/"


def any_path(value):
    if ANY_PATH.fullmatch(value):
        return value
    return "/"


def all_in_one(value):
    if value.startswith("/") and not value.startswith(("//", "/\\")) and not any(c in value for c in "\r\n\t"):
        return value
    return "/"


def no_tab_check(value):
    if value.startswith("/") and not value.startswith(("//", "/\\")):
        return value
    return "/"


@app.route("/one-slash")
def go_one_slash():
    # ok: wdr-py-open-redirect
    redirect(one_slash(request.args["next"]))
    # ok: wdr-py-open-redirect
    redirect(all_in_one(request.args["next"]))
    # ruleid: wdr-py-open-redirect
    redirect(any_path(request.args["next"]))
    # ruleid: wdr-py-open-redirect
    return redirect(no_tab_check(request.args["next"]))


@app.route("/deep-path")
def deep_path():
    name = request.args["name"]
    full = os.path.realpath(os.path.join(ROOT, name))
    if not full.startswith(ROOT + os.sep) or not os.path.isfile(full):
        abort(404)
    # ok: wdr-py-path-traversal
    open(full)
    if name.startswith("/"):
        abort(400)
    # ruleid: wdr-py-path-traversal
    return open(os.path.join(ROOT, name))


def known_column(name):
    if name not in COLUMNS:
        abort(400, description=f"unknown column: {name}")
    return name


def logged_column(name):
    if name not in COLUMNS:
        print("unknown column")
    return name


@app.route("/match")
def match():
    column, _, text = request.args["match"].partition(":")
    known_column(column)
    # ok: wdr-py-sql-injection
    cursor.execute(f"SELECT * FROM notes WHERE {column} = ?", (text,))
    # ruleid: wdr-py-sql-injection
    cursor.execute(f"SELECT * FROM notes WHERE {column} = '{text}'")
    other = request.args["other"]
    logged_column(other)
    # ruleid: wdr-py-sql-injection
    cursor.execute(f"SELECT * FROM notes WHERE {other} = ?", (text,))


@app.errorhandler(404)
def page_not_found(e):
    by_url = '''<h3>%s</h3>''' % request.url
    # ruleid: wdr-py-template-injection
    render_template_string(by_url)
    by_path = '''<h3>%s</h3>''' % request.path
    # ruleid: wdr-py-template-injection
    render_template_string(by_path)
    by_base_url = '''<h3>%s</h3>''' % request.base_url
    # ruleid: wdr-py-template-injection
    render_template_string(by_base_url)
    # ok: wdr-py-template-injection
    return render_template_string('<h3>{{ url }}</h3>', url=request.url), 404


@app.route("/report")
def report():
    try:
        build_report()
    except Exception as e:
        percent = '<h3>%s</h3>' % str(e)
        # ruleid: wdr-py-template-injection
        render_template_string(percent)
        formatted = f'<h3>{e}</h3>'
        # ruleid: wdr-py-template-injection
        render_template_string(formatted)
        # ok: wdr-py-template-injection
        return render_template_string('{{ m }}', m=str(e))


@app.route("/directory")
def directory():
    name = request.args.get("name")
    conn = ldap3.Connection(server)
    # ruleid: wdr-py-ldap-injection
    conn.search("ou=users", f"(uid={name})", attributes=["cn"])
    # ok: wdr-py-ldap-injection
    conn.search("ou=users", f"(uid={ldap3.utils.conv.escape_filter_chars(name)})", attributes=["cn"])
    # ruleid: wdr-py-xpath-injection
    root.xpath("//user[@name='" + name + "']")
    # ok: wdr-py-xpath-injection
    root.xpath("//user[@name=$name]", name=name)
    # ruleid: wdr-py-random-session-value
    session["key"] = str(random.random())
    # ok: wdr-py-random-session-value
    session["key"] = secrets.token_urlsafe()


# Guards that do not hold, and the two that do.
def guard_a01_allow_else():
    x = request.args["x"]
    if x in ALLOWED:
        pass
    else:
        # ruleid: wdr-py-command-injection
        os.system(x)


def guard_a02_allow_sink_in_reject():
    x = request.args["x"]
    if x not in ALLOWED:
        # ruleid: wdr-py-command-injection
        os.system(x)
        return "no"


def guard_a04_allow_reassign_after():
    x = request.args["x"]
    if x not in ALLOWED:
        return "no"
    x = request.args["y"]
    # ruleid: wdr-py-command-injection
    os.system(x)


def guard_a05_allow_from_request():
    x = request.args["x"]
    if x not in request.args.getlist("ok"):
        return "no"
    # ruleid: wdr-py-command-injection
    os.system(x)


def guard_a06_allow_swallowed():
    x = request.args["x"]
    try:
        if x not in ALLOWED:
            raise ValueError()
    except ValueError:
        pass
    # ruleid: wdr-py-command-injection
    os.system(x)


def guard_a07_allow_no_exit():
    x = request.args["x"]
    if x not in ALLOWED:
        log(x)
    # ruleid: wdr-py-command-injection
    os.system(x)


def guard_a08_allow_positive_reassign():
    x = request.args["x"]
    if x in ALLOWED:
        x = request.args["y"]
        # ruleid: wdr-py-command-injection
        os.system(x)


def guard_a09_allow_and():
    x = request.args["x"]
    if x not in ALLOWED and strict:
        return "no"
    # ruleid: wdr-py-command-injection
    os.system(x)


def guard_p01_path_no_exit():
    p = request.args["p"]
    if not p.startswith(ROOT):
        log("bad")
    # ruleid: wdr-py-path-traversal
    open(p)


def guard_p02_path_else():
    p = request.args["p"]
    if p.startswith(ROOT):
        pass
    else:
        # ruleid: wdr-py-path-traversal
        open(p)


def guard_p03_path_sink_in_reject():
    p = request.args["p"]
    if not p.startswith(ROOT):
        # ruleid: wdr-py-path-traversal
        open(p)
        return "no"


def guard_p04_path_root_from_request():
    p = request.args["p"]
    if not p.startswith(request.args["root"]):
        abort(403)
    # ruleid: wdr-py-path-traversal
    open(p)


def guard_p05_path_not_normalized():
    p = os.path.join(ROOT, request.args["p"])
    if not p.startswith(ROOT):
        abort(403)
    # ruleid: wdr-py-path-traversal
    open(p)


def guard_p06_path_reassign():
    p = request.args["p"]
    if not p.startswith(ROOT):
        abort(403)
    p = request.args["q"]
    # ruleid: wdr-py-path-traversal
    open(p)


def guard_p07_name_check_inverted():
    p = request.args["p"]
    if is_safe_name(p):
        abort(403)
    # ruleid: wdr-py-path-traversal
    open(p)


def guard_p08_name_check_else():
    p = request.args["p"]
    if is_safe_name(p):
        pass
    else:
        abort_log()
        # ruleid: wdr-py-path-traversal
        open(p)
        return 1


def guard_p09_slash_sink_in_reject():
    p = request.args["p"]
    if "/" in p:
        # ruleid: wdr-py-path-traversal
        open(p)
        return "no"


def guard_s01_ssrf_allow_else():
    u = request.args["u"]
    if u in ALLOWED:
        pass
    else:
        # ruleid: wdr-py-ssrf
        requests.get(u)


def guard_r01_redirect_no_exit():
    n = request.args["n"]
    if not url_has_allowed_host_and_scheme(n, None):
        log("bad")
    # ruleid: wdr-py-open-redirect
    return redirect(n)


def guard_r02_redirect_check_else():
    n = request.args["n"]
    if url_has_allowed_host_and_scheme(n, None):
        pass
    else:
        # ruleid: wdr-py-open-redirect
        return redirect(n)


def guard_r03_redirect_inverted():
    n = request.args["n"]
    if is_safe_url(n):
        return "no"
    # ruleid: wdr-py-open-redirect
    return redirect(n)


def guard_r04_redirect_manual_no_exit():
    n = request.args["n"]
    if not n.startswith("/") or n.startswith("//") or "\\" in n or not n.isprintable():
        log("bad")
    # ruleid: wdr-py-open-redirect
    return redirect(n)


def guard_r05_redirect_manual_else():
    n = request.args["n"]
    if n.startswith("/") and not n.startswith("//") and "\\" not in n and n.isprintable():
        pass
    else:
        # ruleid: wdr-py-open-redirect
        return redirect(n)


def guard_r06_redirect_var_no_exit():
    n = request.args["n"]
    ok = n.startswith("/") and not n.startswith("//") and "\\" not in n and n.isprintable()
    if not ok:
        log("bad")
    # ruleid: wdr-py-open-redirect
    return redirect(n)


def guard_c01_ok_allow():
    x = request.args["x"]
    if x not in ALLOWED:
        return "no"
    # ok: wdr-py-command-injection
    os.system(x)


def guard_c02_ok_path():
    p = os.path.realpath(request.args["p"])
    if not p.startswith(ROOT):
        abort(403)
    # ok: wdr-py-path-traversal
    open(p)


def guard_exit_through_module():
    p = request.args["p"]
    if not p.startswith(ROOT):
        flask.abort(403)
    # ok: wdr-py-path-traversal
    open(p)
    q = request.args["q"]
    if not q.startswith(ROOT):
        sys.exit(1)
    # ok: wdr-py-path-traversal
    open(q)


def guard_positive_redirect():
    n = request.args["n"]
    if n.startswith("/") and not n.startswith("//") and "\\" not in n and n.isprintable():
        # ok: wdr-py-open-redirect
        return redirect(n)
    return redirect("/")


def guard_either_root():
    p = os.path.realpath(request.args["p"])
    if p.startswith(ROOT) or p.startswith(OTHER_ROOT):
        # ok: wdr-py-path-traversal
        open(p)
    if not debug and p.startswith(ROOT):
        # ok: wdr-py-path-traversal
        open(p)
