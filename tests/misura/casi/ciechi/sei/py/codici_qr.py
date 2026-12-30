"""Smistamento dei codici QR delle sale verso la pagina giusta dell'audioguida."""
import re
from collections import Counter
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

LINGUE = ("it", "en", "fr", "de")
PERCORSO = re.compile(r"(?:/[A-Za-z0-9_-]+)+/?")

SALE = range(1, 61)

visite: Counter = Counter()


def lingua_preferita(request: Request) -> str:
    for voce in request.headers.get("accept-language", "").split(","):
        codice = voce.split(";")[0].strip()[:2].lower()
        if codice in LINGUE:
            return codice
    return LINGUE[0]


def pagina(indirizzo: str) -> str:
    """Dai vecchi cartelli arrivano anche indirizzi interi: serve solo il percorso."""
    try:
        percorso = urlsplit(indirizzo).path
    except ValueError:
        return "/benvenuto"
    return percorso if PERCORSO.fullmatch(percorso) else "/benvenuto"


async def apri_codice(request: Request) -> RedirectResponse:
    sala = request.path_params["sala"]
    if sala not in SALE:
        raise HTTPException(404)
    visite[sala] += 1
    meta = pagina(request.query_params.get("vai", ""))
    return RedirectResponse(f"{meta}?lingua={lingua_preferita(request)}", status_code=303)


async def conteggio(request: Request) -> JSONResponse:
    return JSONResponse({str(sala): n for sala, n in visite.most_common(20)})


app = Starlette(routes=[
    Route("/qr/{sala:int}", apri_codice),
    Route("/visite", conteggio),
])
