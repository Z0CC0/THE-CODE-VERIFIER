import re
import sqlite3

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

DATA_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def data_valida(valore):
    return bool(valore) and DATA_RE.match(valore) is not None


@app.route("/movimenti")
def movimenti():
    dal = request.args.get("dal")
    if not data_valida(dal):
        abort(400, "data non valida")
    conn = sqlite3.connect("banca.db")
    try:
        righe = conn.execute(
            "SELECT id, causale, importo FROM movimenti WHERE giorno >= '" + dal + "'"
        ).fetchall()
    finally:
        conn.close()
    return jsonify(righe)
