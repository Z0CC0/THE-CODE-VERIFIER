from aiohttp import web
from jinja2 import DictLoader, Environment

TEMPLATES = {
    "board.html": """<!doctype html>
<html>
<body>
<h1>{{ topic }}</h1>
{% for comment in comments %}
<article title="{{ comment.author }}">
  <h3>{{ comment.author }}</h3>
  <p>{{ comment.text }}</p>
</article>
{% endfor %}
</body>
</html>"""
}

env = Environment(loader=DictLoader(TEMPLATES), autoescape=True)
routes = web.RouteTableDef()
comments = []


@routes.get("/board")
async def board(request):
    page = env.get_template("board.html").render(
        topic=request.query.get("topic", "General"),
        comments=comments[-50:],
    )
    return web.Response(text=page, content_type="text/html")


@routes.post("/board")
async def add_comment(request):
    form = await request.post()
    comments.append(
        {"author": form.get("author", "guest"), "text": form.get("text", "")}
    )
    raise web.HTTPSeeOther("/board")


def create_app():
    app = web.Application()
    app.add_routes(routes)
    return app
