import ipaddress
import os
import socket
from urllib.parse import urlsplit
from uuid import uuid4

import requests
from flask import Flask, abort, jsonify, request

app = Flask(__name__)

COVERS = os.environ.get("COVERS_DIR", "/srv/library/covers")
MAX_BYTES = 5 * 1024 * 1024


def is_public_address(url):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    try:
        resolved = socket.getaddrinfo(parts.hostname, parts.port or 443)
    except (socket.gaierror, ValueError):
        return False
    return all(ipaddress.ip_address(r[4][0]).is_global for r in resolved)


def download(url):
    response = requests.get(url, timeout=8, stream=True)
    response.raise_for_status()
    content = response.raw.read(MAX_BYTES + 1, decode_content=True)
    if len(content) > MAX_BYTES:
        abort(413)
    return content


@app.post("/books/<int:book_id>/cover")
def import_cover(book_id):
    url = (request.get_json() or {}).get("url", "")
    if not is_public_address(url):
        abort(400, "Address not allowed")
    try:
        content = download(url)
    except requests.RequestException:
        abort(502, "Cover not reachable")
    name = f"{book_id}-{uuid4().hex}.img"
    with open(os.path.join(COVERS, name), "wb") as f:
        f.write(content)
    return jsonify(book=book_id, file=name, size=len(content)), 201
