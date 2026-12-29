import httpx
from fastapi import FastAPI

app = FastAPI()
SERVIZIO = "https://magazzino.example.com/api"


@app.get("/scorte/{articolo}")
async def scorte(articolo: int):
    async with httpx.AsyncClient(timeout=5) as cliente:
        risposta = await cliente.get(f"{SERVIZIO}/articoli/{articolo}/scorte")
    return risposta.json()
