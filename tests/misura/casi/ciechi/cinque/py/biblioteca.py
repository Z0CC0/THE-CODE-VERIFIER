"""Ricerca nel catalogo della biblioteca, con SQL scritto a mano per la classifica."""
import os
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection

app = FastAPI(title="Biblioteca")
motore = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)

ORDINAMENTI = {
    "recenti": "l.acquisito_il DESC, l.id DESC",
    "titolo": "l.titolo ASC",
    "prestiti": "prestiti DESC, l.titolo ASC",
}


def connessione():
    with motore.connect() as conn:
        yield conn


def cerca_libri(conn: Connection, testo: str, ordine: str, pagina: int):
    interrogazione = text(f"""
        SELECT l.id, l.titolo, l.autore, COUNT(p.id) AS prestiti
        FROM libri l LEFT JOIN prestiti p ON p.libro_id = l.id
        WHERE l.titolo ILIKE :testo OR l.autore ILIKE :testo
        GROUP BY l.id, l.titolo, l.autore, l.acquisito_il
        ORDER BY {ORDINAMENTI[ordine]}
        LIMIT 25 OFFSET :salto
    """)
    parametri = {"testo": f"%{testo}%", "salto": (pagina - 1) * 25}
    return [dict(riga) for riga in conn.execute(interrogazione, parametri).mappings()]


@app.get("/libri")
def libri(
    conn: Annotated[Connection, Depends(connessione)],
    q: Annotated[str, Query(min_length=2, max_length=80)],
    ordine: str = "recenti",
    pagina: Annotated[int, Query(ge=1, le=400)] = 1,
):
    if ordine not in ORDINAMENTI:
        raise HTTPException(400, f"ordinamenti disponibili: {', '.join(ORDINAMENTI)}")
    return {"pagina": pagina, "libri": cerca_libri(conn, q, ordine, pagina)}
