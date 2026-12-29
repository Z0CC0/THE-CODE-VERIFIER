import logging
import os

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

log = logging.getLogger(__name__)
NOTES = "/data/notes"


def assert_inside(path: str) -> None:
    if os.path.commonpath([NOTES, os.path.abspath(path)]) != NOTES:
        raise PermissionError(path)


async def delete_note(request: Request) -> JSONResponse:
    name = request.query_params.get("name", "")
    target = os.path.join(NOTES, name)
    try:
        assert_inside(target)
    except PermissionError:
        log.warning("suspicious note path: %s", name)

    if not os.path.isfile(target):
        return JSONResponse({"error": "not found"}, status_code=404)
    os.remove(target)
    return JSONResponse({"deleted": name})


app = Starlette(routes=[Route("/notes", delete_note, methods=["DELETE"])])
