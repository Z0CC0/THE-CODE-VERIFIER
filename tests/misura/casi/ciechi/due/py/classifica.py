import sqlite3

from flask import Blueprint, abort, jsonify, request

classifica_bp = Blueprint("classifica", __name__)

VIETATE = (";", "--", "drop", "delete", "insert", "update", "union")


def controlla_ordinamento(valore):
    basso = valore.lower()
    for parola in VIETATE:
        if parola in basso:
            raise ValueError("ordinamento non ammesso")
    return valore


@classifica_bp.get("/classifica")
def classifica():
    try:
        ordina = controlla_ordinamento(request.args.get("ordina", "punti DESC"))
    except ValueError:
        abort(400)
    with sqlite3.connect("torneo.db") as db:
        righe = db.execute("SELECT nome, punti, vittorie FROM giocatori ORDER BY " + ordina).fetchall()
    return jsonify(righe)
