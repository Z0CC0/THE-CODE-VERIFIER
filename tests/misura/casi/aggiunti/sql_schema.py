import sqlite3
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()


class Filtro(BaseModel):
    testo: str
    ordina: Literal["nome", "prezzo"] = "nome"


@app.post("/cerca")
def cerca(filtro: Filtro):
    with sqlite3.connect("negozio.db") as db:
        query = f"SELECT nome FROM prodotti WHERE nome LIKE ? ORDER BY {filtro.ordina}"
        return db.execute(query, (f"%{filtro.testo}%",)).fetchall()
