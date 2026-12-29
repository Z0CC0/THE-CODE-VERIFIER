import os

from flask import Flask, Response, abort, request

app = Flask(__name__)

LOG_DIR = "/var/app/logs"


@app.get("/log")
def esporta_log():
    richiesto = request.args.get("file", "app.log")
    percorso = os.path.normpath(os.path.join(LOG_DIR, richiesto))
    if not percorso.startswith(LOG_DIR):
        abort(403)
    if not os.path.isfile(percorso):
        abort(404)
    with open(percorso, "r", encoding="utf-8", errors="replace") as fh:
        contenuto = fh.read()
    return Response(contenuto, mimetype="text/plain")
