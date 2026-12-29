import base64
import binascii
import pickle

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


async def restore_cart(request: Request) -> JSONResponse:
    stored = request.cookies.get("cart")
    if not stored:
        return JSONResponse({"items": []})
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
    except (binascii.Error, ValueError):
        return JSONResponse({"items": []}, status_code=400)

    cart = pickle.loads(raw)
    return cart_response(cart)


def cart_response(cart) -> JSONResponse:
    items = cart.get("items", []) if isinstance(cart, dict) else []
    return JSONResponse({"items": items})


app = Starlette(routes=[Route("/cart/restore", restore_cart)])
