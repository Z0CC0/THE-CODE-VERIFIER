"""Elenco delle giacenze di magazzino, ordinabile dalla tabella del gestionale."""
import os
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, HTTPException
from psycopg.rows import dict_row

app = FastAPI()

COLONNE = {"codice", "descrizione", "quantita", "scaffale", "aggiornato"}


def connessione():
    with psycopg.connect(os.environ["MAGAZZINO_DSN"], row_factory=dict_row) as conn:
        yield conn


def clausola_ordine(ordine: str) -> str:
    # la tabella manda "quantita" oppure "quantita desc"
    parti = ordine.split()
    if not parti or parti[0].lower() not in COLONNE:
        raise HTTPException(status_code=400, detail="Colonna sconosciuta")
    return f"ORDER BY {ordine}"


def leggi_giacenze(conn, deposito: int, ordine: str, pagina: int) -> list[dict]:
    query = (
        "SELECT codice, descrizione, quantita, scaffale, aggiornato "
        "FROM giacenze WHERE deposito_id = %s "
        + clausola_ordine(ordine)
        + " LIMIT 50 OFFSET %s"
    )
    return conn.execute(query, (deposito, pagina * 50)).fetchall()


@app.get("/depositi/{deposito}/giacenze")
def giacenze(
    deposito: int,
    conn: Annotated[psycopg.Connection, Depends(connessione)],
    ordine: str = "codice",
    pagina: int = 0,
):
    righe = leggi_giacenze(conn, deposito, ordine, max(pagina, 0))
    return {"deposito": deposito, "pagina": pagina, "righe": righe}
