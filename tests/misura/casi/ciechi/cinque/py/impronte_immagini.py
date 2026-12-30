"""Calcola l'impronta delle immagini del CDN per scoprire i doppioni."""
import hashlib

from aiohttp import ClientError, ClientSession, ClientTimeout, web
from yarl import URL

HOST_IMMAGINI = frozenset({"cdn.example.com", "img.example.com"})
PESO_MASSIMO = 8 * 1024 * 1024
SESSIONE = web.AppKey("sessione", ClientSession)

routes = web.RouteTableDef()


def leggi_indirizzo(testo):
    try:
        indirizzo = URL(testo)
        porta = indirizzo.port
    except ValueError:
        raise web.HTTPBadRequest(text="indirizzo non valido")
    if indirizzo.scheme != "https" or porta != 443 or indirizzo.host not in HOST_IMMAGINI:
        raise web.HTTPBadRequest(text="immagine fuori dal CDN")
    return indirizzo


async def impronta(sessione, indirizzo):
    somma, letti = hashlib.sha256(), 0
    async with sessione.get(indirizzo, allow_redirects=False) as risposta:
        if risposta.status != 200 or not risposta.content_type.startswith("image/"):
            raise web.HTTPBadGateway(text="immagine non disponibile")
        async for pezzo in risposta.content.iter_chunked(64 * 1024):
            letti += len(pezzo)
            if letti > PESO_MASSIMO:
                raise web.HTTPBadGateway(text="immagine troppo grande")
            somma.update(pezzo)
    return {"sha256": somma.hexdigest(), "byte": letti}


@routes.get("/immagini/impronta")
async def calcola(request):
    indirizzo = leggi_indirizzo(request.query.get("url", ""))
    try:
        return web.json_response(await impronta(request.app[SESSIONE], indirizzo))
    except ClientError:
        raise web.HTTPBadGateway(text="CDN non raggiungibile")


async def apri_sessione(app):
    app[SESSIONE] = ClientSession(timeout=ClientTimeout(total=15))
    yield
    await app[SESSIONE].close()


def crea_app():
    app = web.Application()
    app.cleanup_ctx.append(apri_sessione)
    app.add_routes(routes)
    return app
