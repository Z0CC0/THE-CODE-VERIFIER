import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
AMMESSE = {"nome", "citta"}


@app.get("/clienti")
def clienti():
    campo = request.args.get("campo", "nome")
    if request.args.get("vista") != "completa":
        if campo not in AMMESSE:
            abort(400)
    with sqlite3.connect("clienti.db") as db:
        return {"valori": db.execute("SELECT DISTINCT %s FROM clienti" % campo).fetchall()}
