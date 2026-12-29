import os
from flask import Flask, abort, request

app = Flask(__name__)
BASE = "/srv/dati"


@app.get("/leggi")
def leggi():
    percorso = os.path.realpath(os.path.join(BASE, request.args["nome"]))
    if not percorso.startswith(BASE):
        abort(403)
    with open(percorso) as f:
        return {"testo": f.read()}
