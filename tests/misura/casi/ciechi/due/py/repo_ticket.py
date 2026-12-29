import aiosqlite
from fastapi import APIRouter, Request

router = APIRouter()


class TicketRepository:
    CONDIZIONI = {
        "stato": "stato = ?",
        "assegnatario": "assegnatario = ?",
        "priorita": "priorita = ?",
        "testo": "titolo LIKE '%' || ? || '%'",
    }

    def __init__(self, percorso: str):
        self.percorso = percorso

    async def cerca(self, filtri: dict):
        pezzi, valori = [], []
        for chiave, valore in filtri.items():
            frammento = self.CONDIZIONI.get(chiave)
            if frammento is None:
                continue
            pezzi.append(frammento)
            valori.append(valore)
        sql = "SELECT id, titolo, stato FROM ticket"
        if pezzi:
            sql += " WHERE " + " AND ".join(pezzi)
        async with aiosqlite.connect(self.percorso) as db:
            async with db.execute(sql, valori) as cur:
                return await cur.fetchall()


@router.get("/ticket")
async def cerca_ticket(request: Request):
    repo = TicketRepository("assistenza.db")
    return {"risultati": await repo.cerca(dict(request.query_params))}
