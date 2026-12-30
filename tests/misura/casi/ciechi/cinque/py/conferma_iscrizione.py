"""Pagina di conferma dell'iscrizione alla newsletter."""
from html import escape

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

PAGINA = """<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>Iscrizione confermata</title></head>
<body>
<h1>Grazie, {nome}!</h1>
<p>Riceverai la newsletter all'indirizzo {email}.</p>
<p><a class="bottone" href="{ritorno}">Torna al sito</a></p>
</body>
</html>"""


def componi(campi: dict[str, str]) -> str:
    puliti = {chiave: escape(valore, quote=True) for chiave, valore in campi.items()}
    return PAGINA.format(**puliti)


async def conferma(request: Request) -> HTMLResponse:
    campi = {
        "nome": request.query_params.get("nome", "lettore"),
        "email": request.query_params.get("email", ""),
        "ritorno": request.query_params.get("ritorno", "/"),
    }
    return HTMLResponse(componi(campi))


app = Starlette(routes=[Route("/newsletter/conferma", conferma)])
