import re
import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/tabella")
def tabella():
    nome = request.args.get("nome", "")
    if not re.fullmatch(r"[a-z_]+", nome):
        abort(400)
    with sqlite3.connect("dati.db") as db:
        return {"righe": db.execute(f"SELECT * FROM {nome} LIMIT 20").fetchall()}
