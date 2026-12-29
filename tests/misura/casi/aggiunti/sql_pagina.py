import sqlite3
from flask import Flask, request

app = Flask(__name__)


def numero(nome, base, massimo):
    try:
        return min(max(int(request.args.get(nome, base)), 0), massimo)
    except ValueError:
        return base


@app.get("/articoli")
def articoli():
    quanti = numero("quanti", 20, 100)
    salto = numero("salto", 0, 10_000)
    with sqlite3.connect("blog.db") as db:
        righe = db.execute(f"SELECT titolo FROM articoli LIMIT {quanti} OFFSET {salto}").fetchall()
    return {"articoli": righe}
