from functools import wraps

import sqlite3
from flask import Flask, abort, jsonify, request

app = Flask(__name__)


def richiede_id_numerico(vista):
    @wraps(vista)
    def interna(*args, **kwargs):
        if not request.args.get("id", "").isdigit():
            abort(400)
        return vista(*args, **kwargs)

    return interna


@app.get("/admin/utenti")
@richiede_id_numerico
def utenti_del_gruppo():
    azienda = int(request.args["id"])
    gruppo = request.args.get("gruppo", "staff")
    conn = sqlite3.connect("utenti.db")
    query = "SELECT username, ruolo FROM utenti WHERE azienda_id = %d AND gruppo = '%s'" % (azienda, gruppo)
    risultato = conn.execute(query).fetchall()
    conn.close()
    return jsonify(risultato)
