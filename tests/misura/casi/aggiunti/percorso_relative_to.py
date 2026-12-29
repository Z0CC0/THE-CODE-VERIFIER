from pathlib import Path
from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/dati").resolve()


def dentro(nome):
    percorso = (BASE / nome).resolve()
    try:
        percorso.relative_to(BASE)
    except ValueError:
        abort(404)
    return percorso


@app.get("/leggi")
def leggi():
    return {"testo": dentro(request.args["nome"]).read_text(encoding="utf-8")}
