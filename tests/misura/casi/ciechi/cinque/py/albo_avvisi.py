"""Albo pubblico degli avvisi: si filtra con un'espressione regolare scritta dal lettore."""
import asyncio
from collections import deque
from pathlib import Path

import re2
from aiohttp import web

FILE_ALBO = Path("/srv/albo/avvisi.txt")
AVVISI = web.AppKey("avvisi", deque)
AVVISI_TENUTI = 500

routes = web.RouteTableDef()


def compila_filtro(testo):
    opzioni = re2.Options()
    opzioni.max_mem = 1 << 18
    opzioni.log_errors = False
    opzioni.case_sensitive = False
    try:
        return re2.compile(testo, opzioni)
    except re2.error:
        raise web.HTTPBadRequest(text="espressione non valida")


def scegli(filtro, avvisi):
    return [avviso for avviso in avvisi if filtro.search(avviso)]


@routes.get("/albo")
async def elenco(request):
    testo = request.query.get("filtro", "")
    if len(testo) > 80:
        raise web.HTTPBadRequest(text="espressione troppo lunga")
    avvisi = list(request.app[AVVISI])
    if testo:
        avvisi = await asyncio.to_thread(scegli, compila_filtro(testo), avvisi)
    return web.json_response({"avvisi": avvisi[-50:], "trovati": len(avvisi)})


async def carica_avvisi(app):
    app[AVVISI] = deque(maxlen=AVVISI_TENUTI)
    with FILE_ALBO.open(encoding="utf-8") as righe:
        app[AVVISI].extend(riga.strip()[:300] for riga in righe if riga.strip())


def crea_app():
    app = web.Application()
    app.on_startup.append(carica_avvisi)
    app.add_routes(routes)
    return app
