import os
from urllib.parse import urlsplit, urlunsplit

from flask import Flask, abort, redirect, request, session

app = Flask(__name__)
app.secret_key = os.environ["APP_SECRET_KEY"]


class ReturnTarget:
    def __init__(self, hosts, default):
        self.hosts = frozenset(hosts)
        self.default = default

    def resolve(self, raw):
        try:
            parts = urlsplit(raw)
        except ValueError:
            return self.default
        if parts.scheme != "https" or parts.hostname not in self.hosts:
            return self.default
        return urlunsplit(("https", parts.hostname, parts.path, parts.query, ""))


targets = ReturnTarget(
    hosts=["app.example.com", "admin.example.com"],
    default="https://app.example.com/",
)


@app.get("/sso/return")
def sso_return():
    if "user_id" not in session:
        abort(401)
    return redirect(targets.resolve(request.args.get("continue", "")))
