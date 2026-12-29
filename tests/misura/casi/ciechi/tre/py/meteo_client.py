import httpx
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

SERVER_REGIONALI = {
    "nord": "meteo-nord.example.com",
    "centro": "meteo-centro.example.com",
    "sud": "meteo-sud.example.com",
}


def server_regionale(regione: str) -> str:
    try:
        return SERVER_REGIONALI[regione.lower()]
    except KeyError:
        raise HTTPException(status_code=404, detail="regione sconosciuta")


@app.get("/meteo/{regione}/{stazione}")
async def ultima_misura(stazione: int, server: str = Depends(server_regionale)):
    async with httpx.AsyncClient(timeout=5) as client:
        risposta = await client.get(f"https://{server}/stazioni/{stazione}/ultima")
    if risposta.status_code != 200:
        raise HTTPException(status_code=502, detail="stazione non raggiungibile")
    misura = risposta.json()
    return {
        "stazione": stazione,
        "temperatura": misura.get("temperatura"),
        "umidita": misura.get("umidita"),
    }
