import math

from flask import Flask, jsonify, request

app = Flask(__name__)

VIETATE = ("import", "exec", "open", "os.")
FUNZIONI = {"radice": math.sqrt, "pi": math.pi, "arrotonda": round}


def valuta(espressione, variabili):
    for parola in VIETATE:
        if parola in espressione:
            raise ValueError(f"parola non ammessa: {parola}")
    return eval(espressione, {}, {**FUNZIONI, **variabili})


@app.post("/calcola")
def calcola():
    dati = request.get_json()
    variabili = {nome: float(v) for nome, v in dati.get("variabili", {}).items()}
    try:
        risultato = valuta(dati["espressione"], variabili)
    except (ValueError, ZeroDivisionError, SyntaxError) as errore:
        return jsonify(errore=str(errore)), 400
    return jsonify(risultato=str(risultato))
