"""Trova le parole cercate dentro gli articoli, per evidenziarle nella pagina."""
import re

from flask import Flask, jsonify, request

app = Flask(__name__)

ARTICOLI = {
    1: "La raccolta differenziata cambia orario dal primo marzo.",
    2: "Orari estivi della biblioteca e delle sale studio.",
    3: "Nuovi orari per lo sportello: come prenotare (anche online).",
}
PAROLE_MASSIME = 8


def espressione_per(frase):
    parole = [p for p in frase.split() if len(p) >= 2][:PAROLE_MASSIME]
    if not parole:
        return None
    parole.sort(key=len, reverse=True)
    return re.compile("|".join(re.escape(p) for p in parole), re.IGNORECASE)


def posizioni(espressione, testo):
    return [list(trovata.span()) for trovata in espressione.finditer(testo)]


@app.get("/articoli/cerca")
def cerca():
    frase = request.args.get("q", "")[:120]
    espressione = espressione_per(frase)
    if espressione is None:
        return jsonify(articoli=[])
    risultati = []
    for numero, testo in ARTICOLI.items():
        dove = posizioni(espressione, testo)
        if dove:
            risultati.append({"id": numero, "testo": testo, "evidenzia": dove})
    risultati.sort(key=lambda r: len(r["evidenzia"]), reverse=True)
    return jsonify(articoli=risultati)
