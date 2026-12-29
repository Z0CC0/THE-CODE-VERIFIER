import sqlite3
from flask import Flask, request

app = Flask(__name__)
COLONNE = {"nome": "u.nome", "recenti": "u.creato DESC"}


def elenco(ordine):
    with sqlite3.connect("utenti.db") as db:
        return db.execute("SELECT u.id, u.nome FROM utenti u ORDER BY " + ordine).fetchall()


@app.get("/utenti")
def utenti():
    ordine = COLONNE.get(request.args.get("ordina"), "u.id")
    return {"utenti": elenco(ordine)}
