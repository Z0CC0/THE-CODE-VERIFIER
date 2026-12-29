import sqlite3
from contextlib import closing

from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


def cerca_prodotti(testo):
    with closing(sqlite3.connect("catalogo.db")) as conn:
        return conn.execute(
            "SELECT nome, prezzo FROM prodotti WHERE nome LIKE ? LIMIT 50",
            (f"%{testo}%",),
        ).fetchall()


def riga(nome, prezzo):
    return f"<tr><td>{escape(nome)}</td><td>{prezzo:.2f}</td></tr>"


@app.get("/prodotti")
def prodotti():
    testo = request.args.get("q", "")
    righe = "".join(riga(nome, prezzo) for nome, prezzo in cerca_prodotti(testo))
    return (
        "<!doctype html><html><body>"
        f'<form><input name="q" value="{escape(testo)}"><button>Cerca</button></form>'
        f"<h1>Risultati per {escape(testo)}</h1>"
        f"<table>{righe}</table>"
        "</body></html>"
    )
