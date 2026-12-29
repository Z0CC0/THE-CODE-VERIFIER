import os

from flask import Flask, Response, abort, request

app = Flask(__name__)
CARTELLA = os.environ.get("ALLEGATI_DIR", "/srv/pratiche")


def percorso_allegato(pratica, nome):
    return os.path.join(CARTELLA, str(pratica), nome)


def leggi(percorso):
    try:
        with open(percorso, "rb") as origine:
            return origine.read()
    except OSError:
        return None


@app.get("/pratiche/<int:pratica>/allegato")
def scarica(pratica):
    nome = request.args.get("nome", "")
    contenuto = leggi(percorso_allegato(pratica, nome))
    if contenuto is None:
        abort(404)
    return Response(contenuto, mimetype="application/octet-stream")


@app.get("/pratiche/<int:pratica>/allegati")
def elenco(pratica):
    cartella = os.path.join(CARTELLA, str(pratica))
    if not os.path.isdir(cartella):
        abort(404)
    return {"pratica": pratica, "allegati": sorted(os.listdir(cartella))}
