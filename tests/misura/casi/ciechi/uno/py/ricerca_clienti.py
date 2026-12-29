import sqlite3
from fastapi import FastAPI, HTTPException, Query

app = FastAPI()


def get_connection():
    conn = sqlite3.connect("crm.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.get("/clienti/cerca")
def cerca_clienti(nome: str = Query(..., min_length=2, max_length=80)):
    conn = get_connection()
    try:
        sql = f"SELECT id, nome, email FROM clienti WHERE nome LIKE '%{nome}%' ORDER BY nome"
        righe = conn.execute(sql).fetchall()
    finally:
        conn.close()
    if not righe:
        raise HTTPException(status_code=404, detail="Nessun cliente trovato")
    return [dict(r) for r in righe]
