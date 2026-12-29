import hashlib
import hmac
import os
import pickle

from flask import Flask, abort, request

app = Flask(__name__)
CHIAVE = os.environ["CHIAVE_FIRMA"].encode()


@app.post("/riprendi")
def riprendi():
    dati = request.get_data()
    firma = hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(firma, request.headers.get("X-Firma", "")):
        abort(403)
    return {"passo": pickle.loads(dati)["passo"]}
