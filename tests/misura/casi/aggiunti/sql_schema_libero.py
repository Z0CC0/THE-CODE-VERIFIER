import sqlite3

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI()


class Filtro(BaseModel):
    testo: str
    ordina: str = Field("nome", max_length=40)


@app.post("/cerca")
def cerca(filtro: Filtro):
    with sqlite3.connect("negozio.db") as db:
        query = f"SELECT nome FROM prodotti WHERE nome LIKE ? ORDER BY {filtro.ordina}"
        return db.execute(query, (f"%{filtro.testo}%",)).fetchall()
