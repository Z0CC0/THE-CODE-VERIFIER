import shlex
import subprocess

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

SERVIZI = {
    "web": "/var/log/app/web.log",
    "code": "/var/log/app/code.log",
    "posta": "/var/log/app/posta.log",
}


def ultime_righe(file_log, testo, quante=50):
    comando = f"grep -F -- {shlex.quote(testo)} {file_log} | tail -n {quante}"
    esito = subprocess.run(
        comando, shell=True, capture_output=True, text=True, timeout=30
    )
    return esito.stdout.splitlines()


@app.get("/log/<servizio>")
def cerca(servizio):
    file_log = SERVIZI.get(servizio)
    if file_log is None:
        abort(404)
    testo = request.args.get("testo", "").strip()
    if not testo:
        abort(400, "manca il testo da cercare")
    return jsonify(servizio=servizio, righe=ultime_righe(file_log, testo))
