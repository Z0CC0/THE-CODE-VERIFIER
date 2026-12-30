"""Scrive titolo e autore nei metadati delle foto dell'archivio."""
import shlex
import subprocess
from pathlib import Path

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
ARCHIVIO = Path("/srv/foto/originali")


def scrivi_metadati(foto, titolo, autore):
    # exiftool vuole il valore tutto in un argomento, spazi compresi
    comando = (
        f'exiftool -overwrite_original '
        f'-Title="{shlex.quote(titolo)}" '
        f'-Artist="{shlex.quote(autore)}" '
        f'{foto} && touch {foto}.fatto'
    )
    subprocess.run(comando, shell=True, check=True, timeout=30)


@app.put("/foto/<uuid:foto_id>/didascalia")
def aggiorna_didascalia(foto_id):
    foto = ARCHIVIO / f"{foto_id}.jpg"
    if not foto.exists():
        abort(404)
    dati = request.get_json()
    titolo = dati.get("titolo", "").strip()[:120]
    autore = dati.get("autore", "").strip()[:80]
    if not titolo:
        return jsonify(errore="titolo mancante"), 400
    try:
        scrivi_metadati(foto, titolo, autore)
    except subprocess.SubprocessError:
        return jsonify(errore="metadati non aggiornati"), 500
    return jsonify(foto=str(foto_id), titolo=titolo)
