import sqlite3
from enum import Enum

from fastapi import APIRouter, Query

router = APIRouter(prefix="/catalogo")


class Ordine(str, Enum):
    nome = "nome"
    prezzo = "prezzo"
    creato = "creato_il"


@router.get("/prodotti")
def elenco_prodotti(categoria: str, ordine: Ordine = Query(Ordine.nome)):
    conn = sqlite3.connect("negozio.db")
    conn.row_factory = sqlite3.Row
    try:
        righe = conn.execute(
            f"SELECT id, nome, prezzo FROM prodotti WHERE categoria = ? ORDER BY {ordine.value}",
            (categoria,),
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in righe]
