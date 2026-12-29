import os
from flask import Flask, abort, request

app = Flask(__name__)
BASE = "/srv/dati"


@app.get("/leggi")
def leggi():
    percorso = os.path.realpath(os.path.join(BASE, request.args["nome"]))
    with open(percorso) as f:
        testo = f.read()
    if os.path.commonpath([BASE, percorso]) != BASE:
        app.logger.warning("lettura fuori cartella")
    return {"testo": testo}
