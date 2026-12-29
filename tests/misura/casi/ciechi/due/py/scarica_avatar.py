import ipaddress
import socket
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web


def indirizzo_pubblico(url: str) -> bool:
    host = urlsplit(url).hostname
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (OSError, ValueError):
        return False
    return ip.is_global


async def importa_avatar(request: web.Request) -> web.Response:
    corpo = await request.json()
    sorgente = corpo.get("sorgente", "")
    indirizzo_pubblico(sorgente)

    async with aiohttp.ClientSession() as sessione:
        async with sessione.get(sorgente) as risposta:
            contenuto = await risposta.read()
    return web.Response(body=contenuto[:1_000_000], content_type="application/octet-stream")


app = web.Application()
app.router.add_post("/avatar/importa", importa_avatar)
