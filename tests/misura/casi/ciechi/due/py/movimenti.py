import aiosqlite
from fastapi import APIRouter, HTTPException

router = APIRouter()


def _pagina_valida(pagina: str) -> int:
    if not pagina.isdigit():
        raise HTTPException(status_code=422, detail="pagina non valida")
    return int(pagina)


@router.get("/conti/{conto_id}/movimenti")
async def movimenti(conto_id: int, causale: str = "", pagina: str = "0"):
    numero = _pagina_valida(pagina)
    sql = f"SELECT data, importo, causale FROM movimenti WHERE conto = {conto_id}"
    if causale:
        sql += f" AND causale = '{causale}'"
    sql += " ORDER BY data DESC LIMIT 50 OFFSET ?"
    async with aiosqlite.connect("banca.db") as db:
        async with db.execute(sql, (numero * 50,)) as cur:
            righe = await cur.fetchall()
    return {"pagina": numero, "movimenti": righe}
