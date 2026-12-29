import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

PREFISSO = "https://hooks.example.com"


@app.post("/webhook/prova")
def prova_webhook():
    url = request.form.get("url", "").strip()
    if not url.startswith(PREFISSO):
        return jsonify(errore="destinazione non consentita"), 403
    try:
        risposta = requests.post(url, json={"evento": "test"}, timeout=5)
    except requests.RequestException as errore:
        return jsonify(errore=str(errore)), 502
    return jsonify(stato=risposta.status_code, corpo=risposta.text[:1000])
