import asyncio

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route


async def stato(request: Request):
    voce = request.path_params["voce"]
    match voce:
        case "disco":
            comando = ["df", "-h"]
        case "memoria":
            comando = ["free", "-m"]
        case "carico":
            comando = ["uptime"]
        case _:
            return JSONResponse({"errore": "voce sconosciuta"}, status_code=404)

    processo = await asyncio.create_subprocess_exec(*comando, stdout=asyncio.subprocess.PIPE)
    uscita, _ = await processo.communicate()
    return PlainTextResponse(uscita.decode(errors="replace"))


app = Starlette(routes=[Route("/stato/{voce}", stato)])
