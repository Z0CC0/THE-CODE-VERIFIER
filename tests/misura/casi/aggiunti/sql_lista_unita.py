import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/ordini")
def ordini():
    numeri = ",".join(request.args.getlist("n"))
    with sqlite3.connect("negozio.db") as db:
        righe = db.execute(f"SELECT * FROM ordini WHERE id IN ({numeri})").fetchall()
    return {"ordini": righe}
