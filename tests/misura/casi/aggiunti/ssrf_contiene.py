import urllib.request
from flask import Flask, abort, request

app = Flask(__name__)


@app.post("/richiama")
def richiama():
    indirizzo = request.get_json()["indirizzo"]
    if "example.com" not in indirizzo:
        abort(400)
    with urllib.request.urlopen(indirizzo, timeout=5) as r:
        return {"stato": r.status}
