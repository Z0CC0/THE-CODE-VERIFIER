"""Pagina con la mappa delle fermate."""
import json

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

PAGINA = """<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>Fermate</title>
<link rel="stylesheet" href="/static/mappa.css"></head>
<body>
<div id="mappa"></div>
<script>
  const impostazioni = %s;
</script>
<script src="/static/mappa.js"></script>
</body>
</html>"""

CENTRO = (45.07, 7.68)


def numero(testo: str | None, predefinito: float) -> float:
    try:
        return float(testo)
    except (TypeError, ValueError):
        return predefinito


def impostazioni(request: Request) -> dict:
    parametri = request.query_params
    return {
        "centro": [
            numero(parametri.get("lat"), CENTRO[0]),
            numero(parametri.get("lon"), CENTRO[1]),
        ],
        "linea": parametri.get("linea", ""),
        "ricerca": parametri.get("cerca", ""),
    }


async def mappa(request: Request) -> HTMLResponse:
    # json.dumps mette le virgolette e protegge quelle dentro ai testi
    return HTMLResponse(PAGINA % json.dumps(impostazioni(request)))


app = Starlette(routes=[Route("/fermate", mappa)])
