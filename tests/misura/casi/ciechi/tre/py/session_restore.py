import base64
import pickle

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)
COOKIE = "cart"


def encode_cart(cart):
    return base64.urlsafe_b64encode(pickle.dumps(cart)).decode("ascii")


def decode_cart(raw):
    return pickle.loads(base64.urlsafe_b64decode(raw))


def current_cart():
    raw = request.cookies.get(COOKIE)
    return decode_cart(raw) if raw else {}


@app.get("/cart")
def show_cart():
    return jsonify(current_cart())


@app.post("/cart")
def add_item():
    item = request.get_json()
    cart = current_cart()
    sku = str(item["sku"])
    cart[sku] = cart.get(sku, 0) + int(item.get("quantity", 1))
    response = make_response(jsonify(cart), 201)
    response.set_cookie(COOKIE, encode_cart(cart), httponly=True, secure=True, samesite="Lax")
    return response
