"""Genera i file audio degli annunci di stazione."""
import asyncio
import os
from pathlib import Path
from uuid import uuid4

from aiohttp import web

CARTELLA = Path(os.environ.get("ANNUNCI_DIR", "/var/lib/annunci"))
MODELLI = {
    "ritardo": "Il treno {treno} viaggia con {minuti} minuti di ritardo",
    "binario": "Il treno {treno} parte dal binario {binario}",
    "libero": "{testo}",
}


def componi(dati: dict) -> str:
    modello = MODELLI.get(dati.get("tipo"), MODELLI["libero"])
    campi = {
        "treno": str(dati.get("treno", "")),
        "minuti": int(dati.get("minuti", 0)),
        "binario": int(dati.get("binario", 1)),
        "testo": str(dati.get("testo", "")),
    }
    return modello.format(**campi)


async def sintetizza(messaggio: str) -> Path:
    uscita = CARTELLA / f"{uuid4().hex}.wav"
    processo = await asyncio.create_subprocess_shell(
        f'espeak-ng -v it -s 140 -w {uscita} "{messaggio}"',
        stderr=asyncio.subprocess.DEVNULL,
    )
    if await processo.wait() != 0:
        raise web.HTTPBadGateway(reason="Sintesi non riuscita")
    return uscita


async def crea_annuncio(request: web.Request) -> web.Response:
    dati = await request.json()
    uscita = await sintetizza(componi(dati))
    return web.json_response({"audio": uscita.name}, status=201)


def crea_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/annunci", crea_annuncio)
    return app


if __name__ == "__main__":
    web.run_app(crea_app(), host="127.0.0.1", port=8085)
