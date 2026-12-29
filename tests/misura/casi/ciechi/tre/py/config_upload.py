import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024


def parse_settings(stream):
    settings = yaml.safe_load(stream)
    if not isinstance(settings, dict):
        raise ValueError("the file must contain a mapping")
    name = settings.get("name", "default")
    if not isinstance(name, str):
        raise ValueError("name must be text")
    return {
        "name": name[:80],
        "replicas": int(settings.get("replicas", 1)),
        "public": settings.get("public") is True,
    }


@app.post("/settings")
def upload_settings():
    uploaded = request.files.get("file")
    if uploaded is None:
        return jsonify(error="file missing"), 400
    try:
        settings = parse_settings(uploaded.stream)
    except (yaml.YAMLError, ValueError, TypeError):
        return jsonify(error="invalid settings file"), 400
    return jsonify(settings), 201
