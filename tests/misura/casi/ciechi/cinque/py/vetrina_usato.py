"""Vetrina paginata: lo stato della pagina viaggia nel link «successiva»."""
import base64
import binascii
import hashlib
import hmac
import os
import pickle

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.routing import Route

CHIAVE = os.environ["CHIAVE_CURSORI"].encode()
ARTICOLI = [{"id": n, "genere": "bici" if n % 3 else "sci"} for n in range(1, 400)]
PER_PAGINA = 20


def firma(contenuto: bytes) -> bytes:
    return hmac.new(CHIAVE, contenuto, hashlib.sha256).digest()


def scrivi_cursore(stato: dict) -> str:
    contenuto = pickle.dumps(stato)
    return base64.urlsafe_b64encode(firma(contenuto) + contenuto).decode()


def leggi_cursore(testo: str) -> dict:
    try:
        grezzo = base64.urlsafe_b64decode(testo.encode())
    except (binascii.Error, ValueError):
        raise HTTPException(400, "cursore non valido")
    ricevuta, contenuto = grezzo[:32], grezzo[32:]
    if not hmac.compare_digest(ricevuta, firma(contenuto)):
        raise HTTPException(400, "cursore non valido")
    return pickle.loads(contenuto)


async def vetrina(request):
    if "cursore" in request.query_params:
        stato = leggi_cursore(request.query_params["cursore"])
    else:
        stato = {"dopo": 0, "genere": request.query_params.get("genere", "bici")}
    scelti = [a for a in ARTICOLI if a["id"] > stato["dopo"] and a["genere"] == stato["genere"]]
    pagina = scelti[:PER_PAGINA]
    seguente = None
    if len(scelti) > PER_PAGINA:
        seguente = scrivi_cursore({**stato, "dopo": pagina[-1]["id"]})
    return JSONResponse({"articoli": pagina, "successiva": seguente})


app = Starlette(routes=[Route("/vetrina", vetrina)])
