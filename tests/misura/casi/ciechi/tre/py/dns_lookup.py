import functools
import re
import subprocess

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOSTNAME = re.compile(rf"{LABEL}(?:\.{LABEL})+")


def with_hostname(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        host = request.args.get("host", "")
        if len(host) > 253 or not HOSTNAME.fullmatch(host):
            abort(400, "host is not a valid name")
        return view(host, *args, **kwargs)

    return wrapper


@app.get("/dns")
@with_hostname
def lookup(host):
    result = subprocess.run(
        ["dig", "+short", host],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return jsonify(host=host, addresses=result.stdout.split())
