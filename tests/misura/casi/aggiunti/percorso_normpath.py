import os
from flask import Flask, request

app = Flask(__name__)
BASE = "/srv/dati"


@app.get("/leggi")
def leggi():
    percorso = os.path.normpath(os.path.join(BASE, request.args["nome"]))
    with open(percorso) as f:
        return {"testo": f.read()}
