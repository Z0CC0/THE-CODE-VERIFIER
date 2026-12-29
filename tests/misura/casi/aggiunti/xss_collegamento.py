import html
from flask import Flask, request

app = Flask(__name__)


@app.get("/profilo")
def profilo():
    sito = html.escape(request.args.get("sito", ""))
    return f'<!doctype html><p><a href="{sito}">Il mio sito</a></p>'
