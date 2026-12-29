import jwt
from flask import Flask, request

app = Flask(__name__)


@app.get("/profilo")
def profilo():
    token = request.headers["Authorization"].removeprefix("Bearer ")
    dati = jwt.decode(token, options={"verify_signature": False})
    return {"utente": dati["sub"]}
