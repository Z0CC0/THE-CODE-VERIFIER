from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route


async def not_found_report(request: Request) -> PlainTextResponse:
    missing = request.query_params.get("resource", "unknown")
    message = f"Resource {missing} does not exist.\nPlease check the address and try again.\n"
    return PlainTextResponse(
        message,
        status_code=404,
        headers={"X-Content-Type-Options": "nosniff"},
    )


app = Starlette(routes=[Route("/missing", not_found_report)])
