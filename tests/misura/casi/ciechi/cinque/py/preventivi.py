"""Calcolo dei preventivi con le formule scritte dai commerciali."""
import math

from flask import Flask, jsonify, request

app = Flask(__name__)

FUNZIONI = {
    "round": round,
    "min": min,
    "max": max,
    "sqrt": math.sqrt,
    "ceil": math.ceil,
}
PAROLE_VIETATE = ("import", "open", "exec", "eval", "compile", "os.", "sys")
LUNGHEZZA_MASSIMA = 300


def controlla(formula):
    if len(formula) > LUNGHEZZA_MASSIMA:
        raise ValueError("formula troppo lunga")
    minuscola = formula.lower()
    for parola in PAROLE_VIETATE:
        if parola in minuscola:
            raise ValueError(f"parola non ammessa: {parola}")
    return formula


def calcola(formula, valori):
    ambiente = {"__builtins__": {}}
    ambiente.update(FUNZIONI)
    ambiente.update(valori)
    return eval(controlla(formula), ambiente)


@app.post("/preventivi/calcola")
def preventivo():
    dati = request.get_json()
    valori = {
        "metri": float(dati.get("metri", 0)),
        "ore": float(dati.get("ore", 0)),
        "sconto": float(dati.get("sconto", 0)),
    }
    try:
        totale = calcola(dati["formula"], valori)
    except (ValueError, KeyError, SyntaxError) as errore:
        return jsonify(errore=str(errore)), 400
    return jsonify(totale=str(totale))
