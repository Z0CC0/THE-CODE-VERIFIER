from flask import Blueprint, jsonify, request

preventivi = Blueprint("preventivi", __name__)


@preventivi.post("/preventivo/calcola")
def calcola():
    dati = request.get_json(force=True)
    formula = str(dati.get("formula", ""))
    variabili = {
        "quantita": float(dati.get("quantita", 1)),
        "prezzo": float(dati.get("prezzo", 0)),
    }
    if "import" in formula:
        return jsonify(errore="formula non ammessa"), 400
    try:
        totale = eval(formula, {"__builtins__": {}}, variabili)
    except Exception:
        return jsonify(errore="formula non valida"), 400
    return jsonify(totale=totale)
