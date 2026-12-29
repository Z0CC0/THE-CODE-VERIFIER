from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.get("/saluto")
def saluto():
    nome = escape(request.args.get("nome", "ospite"))
    return f"<!doctype html><title>Ciao</title><p>Ciao <b>{nome}</b></p>"
