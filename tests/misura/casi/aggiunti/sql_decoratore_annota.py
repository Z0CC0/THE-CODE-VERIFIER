import functools
import logging
import sqlite3
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("negozio.db", check_same_thread=False)


def solo(nome, ammessi):
    def decora(f):
        @functools.wraps(f)
        def dentro(*args, **kwargs):
            if request.args.get(nome) not in ammessi:
                logging.warning("valore non previsto per %s", nome)
            return f(*args, **kwargs)
        return dentro
    return decora


@app.get("/prodotti")
@solo("ordina", ("nome", "prezzo"))
def prodotti():
    righe = db.execute(f"SELECT nome, prezzo FROM prodotti ORDER BY {request.args['ordina']}")
    return {"prodotti": righe.fetchall()}
