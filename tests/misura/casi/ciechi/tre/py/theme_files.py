from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file

app = Flask(__name__)
THEMES = Path("/var/www/shop/themes")


def tidy(name):
    return name.replace("../", "").lstrip("/")


@app.get("/themes")
def installed():
    return jsonify(sorted(p.name for p in THEMES.iterdir() if p.is_dir()))


@app.get("/themes/asset")
def asset():
    name = tidy(request.args.get("file", ""))
    target = THEMES / name
    if not target.is_file():
        abort(404)
    return send_file(target, max_age=3600)
