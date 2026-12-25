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
from django.http import HttpResponse
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme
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
