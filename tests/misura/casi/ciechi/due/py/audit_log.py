import asyncpg
from aiohttp import web

routes = web.RouteTableDef()

PUBLIC_COLUMNS = {"created_at", "action"}


@routes.get("/audit")
async def audit_log(request: web.Request) -> web.Response:
    column = request.query.get("column", "created_at")
    is_staff = request.headers.get("X-Role") == "staff"

    if not is_staff:
        if column not in PUBLIC_COLUMNS:
            raise web.HTTPBadRequest(text="unknown column")

    pool: asyncpg.Pool = request.app["pool"]
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            f"SELECT actor, action, {column} AS value FROM audit ORDER BY created_at DESC LIMIT 100"
        )
    return web.json_response([{"actor": r["actor"], "value": str(r["value"])} for r in rows])
