import os
import shlex
import subprocess
from uuid import uuid4

from flask import Flask, jsonify, request

app = Flask(__name__)

CODA = "/var/spool/etichette"
STAMPANTE = "magazzino-a"


def scrivi_etichetta(codice: str, quantita: int) -> str:
    percorso = os.path.join(CODA, f"{uuid4().hex}.txt")
    with open(percorso, "w", encoding="utf-8") as f:
        f.write(f"{codice}\nQ.TA {quantita}\n")
    return percorso


def stampa(titolo: str, percorso: str) -> bool:
    # una stampa alla volta: la termica perde i lavori se arrivano insieme
    titolo = shlex.quote(titolo)
    comando = (
        f"flock -w 10 {CODA}/.lock "
        f'sh -c "lpr -P {STAMPANTE} -T {titolo} {percorso} && rm {percorso}"'
    )
    esito = subprocess.run(comando, shell=True, timeout=30)
    return esito.returncode == 0


@app.post("/etichette")
def nuova_etichetta():
    dati = request.get_json()
    codice = str(dati["codice"])[:40]
    quantita = int(dati.get("quantita", 1))
    titolo = dati.get("titolo") or f"Collo {codice}"

    percorso = scrivi_etichetta(codice, quantita)
    if not stampa(titolo, percorso):
        return jsonify(errore="stampa non riuscita"), 502
    return jsonify(codice=codice, stato="in stampa"), 202
