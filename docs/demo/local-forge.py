#!/usr/bin/env python3
"""A local stand-in for the two GitHub REST calls that `wardori fix --pr` makes.

It is only for the demo: nothing leaves this machine and no pull request is
created anywhere. The description that Wardori would have sent is written to a
file, so that the Remediation Evidence Block can be read.

usage: local-forge.py CERT KEY PORT_FILE BODY_FILE
"""
import json
import ssl
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

CERT, KEY, PORT_FILE, BODY_FILE = sys.argv[1:5]
PULLS = "/api/v3/repos/demo/app/pulls"


class Forge(BaseHTTPRequestHandler):
    def reply(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] == PULLS:
            return self.reply(200, [])
        self.reply(404, {"message": "the demo forge does not have this"})

    def do_POST(self):
        if self.path != PULLS:
            return self.reply(404, {"message": "the demo forge does not have this"})
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with open(BODY_FILE, "w", encoding="utf-8") as f:
            f.write(body["body"])
        self.reply(201, {
            "number": 1,
            "html_url": f"https://{self.headers['Host']}/demo/app/pull/1",
            "state": "open",
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", 0), Forge)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(CERT, KEY)
server.socket = context.wrap_socket(server.socket, server_side=True)
with open(PORT_FILE, "w", encoding="utf-8") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
