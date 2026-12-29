import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/ordini")
def ordini():
    numeri = request.args.getlist("n")
    segni = ",".join("?" for _ in numeri)
    with sqlite3.connect("negozio.db") as db:
        righe = db.execute(f"SELECT * FROM ordini WHERE id IN ({segni})", numeri).fetchall()
    return {"ordini": righe}
