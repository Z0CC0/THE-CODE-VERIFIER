from flask import Flask, abort

app = Flask(__name__)


@app.get("/ricevute/<int:numero>")
def ricevuta(numero):
    try:
        with open(f"/srv/ricevute/{numero:08d}.txt", encoding="utf-8") as f:
            return {"testo": f.read()}
    except FileNotFoundError:
        abort(404)
