from urllib.parse import urlparse

from flask import Flask, abort, redirect, request

app = Flask(__name__)


def trusted(target):
    host = urlparse(target).netloc
    return "example.com" in host


@app.get("/sso/callback")
def callback():
    token = request.args.get("token")
    if not token:
        abort(400)
    relay = request.args.get("relay_state", "https://app.example.com/")
    if not trusted(relay):
        abort(403)
    response = redirect(relay)
    response.set_cookie("sso_session", token, httponly=True, secure=True)
    return response
