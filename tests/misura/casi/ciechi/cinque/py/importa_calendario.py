"""Importa un calendario pubblico (.ics) a partire dal suo indirizzo."""
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.routing import Route

HOST_INTERNI = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"}
RETI_INTERNE = ("10.", "192.168.", "172.16.")
SUFFISSI_INTERNI = (".local", ".internal", ".localhost")


def controlla_indirizzo(indirizzo: str) -> str:
    parti = urlsplit(indirizzo)
    host = (parti.hostname or "").lower()
    if parti.scheme not in ("http", "https") or not host:
        raise HTTPException(400, "indirizzo non valido")
    if host in HOST_INTERNI or host.startswith(RETI_INTERNE) or host.endswith(SUFFISSI_INTERNI):
        raise HTTPException(400, "indirizzo non raggiungibile")
    return indirizzo


def leggi_eventi(testo: str) -> list[dict]:
    eventi, corrente = [], None
    for riga in testo.splitlines():
        chiave, _, valore = riga.partition(":")
        if riga == "BEGIN:VEVENT":
            corrente = {}
        elif riga == "END:VEVENT" and corrente is not None:
            eventi.append(corrente)
            corrente = None
        elif corrente is not None:
            corrente[chiave.split(";")[0].lower()] = valore
    return eventi


async def importa(request):
    dati = await request.json()
    indirizzo = controlla_indirizzo(str(dati.get("indirizzo", "")))
    async with httpx.AsyncClient(timeout=10) as client:
        risposta = await client.get(indirizzo)
    if risposta.status_code != 200:
        return JSONResponse({"errore": "calendario non letto", "risposta": risposta.text[:300]}, 502)
    return JSONResponse({"eventi": leggi_eventi(risposta.text)})


app = Starlette(routes=[Route("/calendari/importa", importa, methods=["POST"])])
