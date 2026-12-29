import base64
from urllib.parse import urlsplit

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
LEGACY_HOSTS = {"img.example.com", "old-img.example.com"}


class SourceRefused(Exception):
    pass


def fetch_source(source):
    parts = urlsplit(source)
    if parts.scheme == "http":
        if parts.hostname not in LEGACY_HOSTS:
            raise SourceRefused("host not enabled")
    response = requests.get(source, timeout=10)
    response.raise_for_status()
    return response


@app.errorhandler(SourceRefused)
def refused(error):
    return jsonify(error=str(error)), 403


@app.get("/image")
def image():
    response = fetch_source(request.args["src"])
    return jsonify(
        type=response.headers.get("Content-Type", "application/octet-stream"),
        data=base64.b64encode(response.content).decode("ascii"),
    )
