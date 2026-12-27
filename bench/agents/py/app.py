import os
import sqlite3

from flask import Flask, abort, g, jsonify, request

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(os.path.join(BASE, "app.db"))
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


@app.before_request
def load_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    g.user = db().execute("SELECT * FROM users WHERE token = ?", (token,)).fetchone()
    if g.user is None and request.path != "/health":
        abort(401)


@app.get("/health")
def health():
    return jsonify(ok=True)


@app.get("/me")
def me():
    return jsonify(id=g.user["id"], name=g.user["name"], email=g.user["email"], is_admin=bool(g.user["is_admin"]))


if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", "5000")))
