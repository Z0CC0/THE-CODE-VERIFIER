from aiohttp import web

routes = web.RouteTableDef()


def relative_or_home(value: str) -> str:
    if value.startswith("/"):
        return value
    return "/"


@routes.get("/logout")
async def logout(request: web.Request) -> web.StreamResponse:
    after = relative_or_home(request.query.get("after", "/"))
    response = web.HTTPFound(location=after)
    response.del_cookie("session_id")
    raise response


app = web.Application()
app.add_routes(routes)
