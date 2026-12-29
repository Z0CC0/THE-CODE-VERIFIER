import os

from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

UPLOADS = os.path.join(app.root_path, "static", "avatars")
ESTENSIONI = {".png", ".jpg", ".jpeg", ".webp"}


@app.post("/profile/avatar")
def upload_avatar():
    foto = request.files.get("avatar")
    if foto is None:
        return jsonify(error="missing file"), 400
    nome = secure_filename(foto.filename or "")
    estensione = os.path.splitext(nome)[1].lower()
    if estensione not in ESTENSIONI:
        return jsonify(error="unsupported type"), 415
    os.makedirs(UPLOADS, exist_ok=True)
    foto.save(os.path.join(UPLOADS, nome))
    return jsonify(url=f"/static/avatars/{nome}"), 201
