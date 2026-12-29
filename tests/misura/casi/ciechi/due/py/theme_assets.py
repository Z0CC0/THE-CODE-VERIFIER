import os

from aiohttp import web

ROOT = os.path.realpath("/opt/site/themes")


def locate(theme: str, asset: str):
    candidate = os.path.realpath(os.path.join(ROOT, theme, asset))
    if os.path.commonpath([ROOT, candidate]) != ROOT:
        return None
    return candidate


async def serve_asset(request: web.Request) -> web.StreamResponse:
    theme = request.match_info["theme"]
    asset = request.query.get("asset", "style.css")
    full = locate(theme, asset)
    if full is None or not os.path.isfile(full):
        raise web.HTTPNotFound()
    return web.FileResponse(full)


app = web.Application()
app.router.add_get("/themes/{theme}", serve_asset)
