import ipaddress
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/diagnostica/ping")
def ping():
    dati = request.get_json(silent=True) or {}
    try:
        indirizzo = ipaddress.IPv4Address(str(dati.get("ip", "")))
    except ipaddress.AddressValueError:
        return jsonify(errore="indirizzo IP non valido"), 400

    esito = subprocess.run(
        ["ping", "-c", "3", str(indirizzo)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return jsonify(codice=esito.returncode, output=esito.stdout)
