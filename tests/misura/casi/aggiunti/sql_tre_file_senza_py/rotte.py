from flask import Flask, request

from .archivio import leggi
from .controlli import colonna

app = Flask(__name__)


@app.get("/libri")
def libri():
    return {"libri": leggi(colonna(request.args.get("ordina", "titolo")))}
