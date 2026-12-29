from urllib.parse import urlsplit

import requests
from flask import Flask, abort, request

app = Flask(__name__)
SITI = {"immagini.example.com", "cdn.example.com"}


@app.get("/anteprima")
def anteprima():
    indirizzo = request.args["indirizzo"]
    parti = urlsplit(indirizzo)
    if parti.scheme != "https" or parti.hostname not in SITI:
        abort(400)
    risposta = requests.get(indirizzo, timeout=5, allow_redirects=False)
    return {"byte": len(risposta.content)}
