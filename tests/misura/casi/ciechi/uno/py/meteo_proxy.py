import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

ENDPOINT = "https://api.example.com/v1/forecast"


@app.get("/meteo")
def meteo():
    citta = request.args.get("citta", "Roma")
    giorni = request.args.get("giorni", 3, type=int)
    risposta = requests.get(
        ENDPOINT,
        params={"q": citta, "days": giorni},
        timeout=6,
    )
    if risposta.status_code != 200:
        return jsonify(errore="servizio non disponibile"), 502
    return jsonify(risposta.json())
