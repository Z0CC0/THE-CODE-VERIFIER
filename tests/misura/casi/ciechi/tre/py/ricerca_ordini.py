import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


class ArchivioOrdini:
    def __init__(self, percorso):
        self.percorso = percorso

    def _esegui(self, query):
        conn = sqlite3.connect(self.percorso)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(riga) for riga in conn.execute(query)]
        finally:
            conn.close()

    def cerca(self, filtri):
        condizioni = ["annullato = 0"]
        if filtri["cliente"]:
            condizioni.append(f"cliente LIKE '%{filtri['cliente']}%'")
        if filtri["minimo"]:
            condizioni.append(f"totale >= {float(filtri['minimo'])}")
        return self._esegui(
            "SELECT id, cliente, totale FROM ordini WHERE " + " AND ".join(condizioni)
        )


archivio = ArchivioOrdini("negozio.db")


@app.get("/ordini")
def ordini():
    filtri = {
        "cliente": request.args.get("cliente"),
        "minimo": request.args.get("minimo"),
    }
    return jsonify(archivio.cerca(filtri))
