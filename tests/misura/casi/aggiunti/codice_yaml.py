import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/importa")
def importa():
    dati = yaml.load(request.data, Loader=yaml.UnsafeLoader)
    return {"voci": len(dati)}
