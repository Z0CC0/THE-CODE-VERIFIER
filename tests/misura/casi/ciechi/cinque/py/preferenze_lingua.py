"""Cambio lingua: la pagina torna dov'era, con il prefisso della lingua nuova."""
import re

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

LINGUE = ("it", "en", "de")
PAGINA_INTERNA = re.compile(r"(?:/[a-z0-9][a-z0-9_-]*)+/?")


def pagina_richiesta(request: Request) -> str:
    pagina = request.query_params.get("pagina", "")
    if len(pagina) <= 200 and PAGINA_INTERNA.fullmatch(pagina):
        return pagina
    return "/home"


def cambia_prefisso(pagina: str, lingua: str) -> str:
    primo, _, resto = pagina[1:].partition("/")
    if primo in LINGUE:
        pagina = f"/{resto}" if resto else ""
    return pagina if lingua == "it" and pagina else f"/{lingua}{pagina}"


async def cambia_lingua(request: Request):
    lingua = request.path_params["lingua"]
    if lingua not in LINGUE:
        return JSONResponse({"errore": "lingua non disponibile"}, status_code=404)
    destinazione = cambia_prefisso(pagina_richiesta(request), lingua)
    return RedirectResponse(destinazione, status_code=303)


app = Starlette(routes=[Route("/lingua/{lingua}", cambia_lingua)])
