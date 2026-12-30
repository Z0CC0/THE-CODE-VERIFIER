import os

from flask import Flask, abort, jsonify, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

BASE = os.environ.get("FOTO_REPERTI", "/srv/museo/foto")


def percorso_foto(reparto, nome):
    nome = secure_filename(nome)
    if not nome:
        abort(400, "Nome del file non valido")
    cartella = os.path.join(BASE, reparto)
    os.makedirs(cartella, exist_ok=True)
    return os.path.join(cartella, nome)


def libero(percorso):
    """Non sovrascrive: aggiunge un numero se il file esiste gia'."""
    radice, estensione = os.path.splitext(percorso)
    n = 1
    while os.path.exists(percorso):
        percorso = f"{radice}-{n}{estensione}"
        n += 1
    return percorso


@app.post("/reperti/<int:inventario>/foto")
def aggiungi_foto(inventario):
    foto = request.files.get("foto")
    if foto is None or not foto.filename:
        abort(400, "Manca la foto")
    reparto = request.form.get("reparto", "generale").strip()
    percorso = libero(percorso_foto(reparto, f"{inventario}_{foto.filename}"))
    foto.save(percorso)
    return jsonify(inventario=inventario, file=os.path.basename(percorso)), 201
