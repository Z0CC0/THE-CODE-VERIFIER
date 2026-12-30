"""Ricerca nelle note giornaliere degli osservatori (una nota al giorno)."""
import json
import os
from pathlib import Path

import re2
from aiohttp import web

NOTE = web.AppKey("note", dict)
LUNGHEZZA_NOTA = 500

opzioni = re2.Options()
opzioni.case_sensitive = False
opzioni.log_errors = False
opzioni.max_mem = 1 << 18


def carica_note(percorso: Path) -> dict:
    """{"2024-03": {"01": "cielo coperto...", ...}, ...}"""
    mesi = json.loads(percorso.read_text(encoding="utf-8"))
    return {
        mese: {giorno: nota[:LUNGHEZZA_NOTA] for giorno, nota in giorni.items()}
        for mese, giorni in mesi.items()
    }


def filtra(giorni: dict, espressione: str) -> dict:
    motore = re2.compile(espressione, options=opzioni)
    return {g: nota for g, nota in giorni.items() if motore.search(nota)}


async def cerca(request: web.Request) -> web.Response:
    giorni = request.app[NOTE].get(request.match_info["mese"])
    if giorni is None:
        raise web.HTTPNotFound()
    espressione = request.query.get("q", "")
    if not 0 < len(espressione) <= 80:
        raise web.HTTPBadRequest(reason="Ricerca vuota o troppo lunga")
    try:
        trovate = filtra(giorni, espressione)
    except re2.error:
        raise web.HTTPBadRequest(reason="Espressione non valida")
    return web.json_response(trovate)


def crea_app() -> web.Application:
    app = web.Application()
    app[NOTE] = carica_note(Path(os.environ.get("DIARIO", "diario.json")))
    app.router.add_get(r"/diario/{mese:\d{4}-\d{2}}", cerca)
    return app
