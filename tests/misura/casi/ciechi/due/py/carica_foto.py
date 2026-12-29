import os
import uuid

from flask import Blueprint, current_app, jsonify, request

foto = Blueprint("foto", __name__)

ESTENSIONI = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}


@foto.post("/foto")
def carica():
    allegato = request.files.get("immagine")
    if allegato is None:
        return jsonify(errore="manca il file"), 400
    estensione = ESTENSIONI.get(allegato.mimetype)
    if estensione is None:
        return jsonify(errore="formato non accettato"), 415

    nome = uuid.uuid4().hex + estensione
    allegato.save(os.path.join(current_app.config["CARTELLA_FOTO"], nome))
    return jsonify(id=nome, originale=allegato.filename), 201
