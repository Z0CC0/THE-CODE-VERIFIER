import sqlite3

from flask import Flask, g, jsonify, request

app = Flask(__name__)

COLONNE = {
    "data": "data_emissione",
    "importo": "totale",
    "cliente": "ragione_sociale",
}
VERSI = {"su": "ASC", "giu": "DESC"}


def connessione():
    if "db" not in g:
        g.db = sqlite3.connect("contabilita.db")
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def chiudi(_errore):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.get("/fatture")
def fatture():
    colonna = COLONNE.get(request.args.get("ordina"), "data_emissione")
    verso = VERSI.get(request.args.get("verso"), "DESC")
    cliente = request.args.get("cliente", "")
    righe = connessione().execute(
        "SELECT numero, ragione_sociale, totale, data_emissione FROM fatture "
        f"WHERE ragione_sociale LIKE ? ORDER BY {colonna} {verso} LIMIT 200",
        (f"%{cliente}%",),
    )
    return jsonify([dict(riga) for riga in righe])
