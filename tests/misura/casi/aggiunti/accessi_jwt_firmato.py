import os

import jwt
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/profilo")
def profilo():
    token = request.headers["Authorization"].removeprefix("Bearer ")
    try:
        dati = jwt.decode(token, os.environ["CHIAVE_TOKEN"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        abort(401)
    return {"utente": dati["sub"]}
