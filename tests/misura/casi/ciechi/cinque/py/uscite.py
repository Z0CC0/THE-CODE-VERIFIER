"""Conta i clic verso i siti dei partner e poi manda il visitatore a destinazione."""
from collections import Counter
from datetime import date

from aiohttp import web

CLIC = web.AppKey("clic", Counter)
routes = web.RouteTableDef()


def registra(app, campagna):
    app[CLIC][(date.today().isoformat(), campagna)] += 1


@routes.get("/uscita")
async def uscita(request):
    campagna = request.query.get("campagna", "diretta")
    destinazione = request.query.get("url", "/")
    registra(request.app, campagna)
    raise web.HTTPFound(location=destinazione)


@routes.get("/uscite/oggi")
async def riepilogo(request):
    oggi = date.today().isoformat()
    conti = {nome: n for (giorno, nome), n in request.app[CLIC].items() if giorno == oggi}
    return web.json_response({"giorno": oggi, "clic": conti})


def crea_app():
    app = web.Application()
    app[CLIC] = Counter()
    app.add_routes(routes)
    return app


if __name__ == "__main__":
    web.run_app(crea_app(), host="127.0.0.1", port=8081)
