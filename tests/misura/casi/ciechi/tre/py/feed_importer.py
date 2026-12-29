from urllib.parse import urlsplit, urlunsplit

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

FEED_HOSTS = frozenset({"feeds.example.com", "news.example.org"})


def feed_address(raw):
    parts = urlsplit(raw)
    if parts.scheme != "https" or parts.netloc not in FEED_HOSTS:
        raise ValueError("feed not supported")
    return urlunsplit(("https", parts.netloc, parts.path, parts.query, ""))


def read_feed(address):
    response = requests.get(address, timeout=10, allow_redirects=False)
    response.raise_for_status()
    return response.json().get("items", [])


@app.post("/feeds/import")
def import_feed():
    body = request.get_json()
    try:
        address = feed_address(str(body.get("feed", "")))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    items = read_feed(address)
    return jsonify(imported=len(items), titles=[item.get("title") for item in items])
