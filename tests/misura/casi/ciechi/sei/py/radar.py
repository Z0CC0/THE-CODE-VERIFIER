"""Inoltra al browser le immagini radar dei centri meteo convenzionati."""
import httpx
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.routing import Route

CENTRI = frozenset({"radar.example.com", "tiles.radar.example.com", "satellite.example.org"})
FORMATI = {"image/png", "image/webp"}


def leggi_indirizzo(testo: str) -> httpx.URL:
    try:
        url = httpx.URL(testo)
    except httpx.InvalidURL:
        raise HTTPException(400, "Indirizzo non valido")
    if url.scheme != "https" or url.host not in CENTRI or url.port is not None:
        raise HTTPException(403, "Centro non convenzionato")
    if url.userinfo:
        raise HTTPException(400, "Indirizzo non valido")
    return url


async def scarica(url: httpx.URL) -> httpx.Response:
    async with httpx.AsyncClient(timeout=6, follow_redirects=False) as client:
        try:
            return await client.get(url)
        except httpx.HTTPError:
            raise HTTPException(502, "Centro non raggiungibile")


async def immagine(request) -> Response:
    url = leggi_indirizzo(request.query_params.get("url", ""))
    risposta = await scarica(url)
    formato = risposta.headers.get("content-type", "").split(";")[0].strip()
    if risposta.status_code != 200 or formato not in FORMATI:
        raise HTTPException(502, "Immagine non disponibile")
    return Response(
        risposta.content,
        media_type=formato,
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "max-age=120"},
    )


app = Starlette(routes=[Route("/radar", immagine)])
