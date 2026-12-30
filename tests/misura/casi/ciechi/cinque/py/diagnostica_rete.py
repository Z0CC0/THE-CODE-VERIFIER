"""Pannello di diagnostica: traccia il percorso verso un apparato."""
import asyncio
import ipaddress

from aiohttp import web

SALTI_MASSIMI = 12
routes = web.RouteTableDef()


def leggi_indirizzo(dati):
    indirizzo = str(dati.get("indirizzo", "")).strip()
    try:
        ipaddress.ip_address(indirizzo)
    except ValueError:
        raise web.HTTPBadRequest(text="indirizzo IP non valido")
    return indirizzo


async def traccia(indirizzo):
    comando = f"traceroute -n -m {SALTI_MASSIMI} {indirizzo} | tail -n +2"
    processo = await asyncio.create_subprocess_shell(
        comando,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        uscita, _ = await asyncio.wait_for(processo.communicate(), timeout=60)
    except asyncio.TimeoutError:
        processo.kill()
        raise web.HTTPGatewayTimeout()
    return uscita.decode(errors="replace").splitlines()


@routes.post("/diagnostica/percorso")
async def percorso(request):
    dati = await request.json()
    indirizzo = leggi_indirizzo(dati)
    return web.json_response({"salti": await traccia(indirizzo)})


def crea_app():
    app = web.Application()
    app.add_routes(routes)
    return app


if __name__ == "__main__":
    web.run_app(crea_app(), host="127.0.0.1", port=8080)
