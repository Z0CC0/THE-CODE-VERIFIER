import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)

COLONNE = {
    "data": "created_at",
    "totale": "total_amount",
    "cliente": "customer_name",
}


def db():
    conn = sqlite3.connect("negozio.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.get("/ordini")
def lista_ordini():
    chiave = request.args.get("ordina", "data")
    colonna = COLONNE.get(chiave, "created_at")
    verso = "ASC" if request.args.get("verso") == "su" else "DESC"
    query = f"SELECT id, customer_name, total_amount FROM orders ORDER BY {colonna} {verso} LIMIT 100"
    with db() as conn:
        righe = conn.execute(query).fetchall()
    return jsonify([dict(r) for r in righe])
