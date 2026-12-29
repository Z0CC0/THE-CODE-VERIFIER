from urllib.parse import urlsplit

import requests
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/anteprima")
def anteprima():
    indirizzo = request.args["indirizzo"]
    if not (urlsplit(indirizzo).hostname or "").endswith("example.com"):
        abort(400)
    risposta = requests.get(indirizzo, timeout=5, allow_redirects=False)
    return {"byte": len(risposta.content)}
