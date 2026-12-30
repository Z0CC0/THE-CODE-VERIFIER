"""Anteprima dei collegamenti incollati nella chat."""
import requests
from bs4 import BeautifulSoup
from flask import Flask, jsonify, request

app = Flask(__name__)
INTESTAZIONI = {"User-Agent": "AnteprimaChat/1.4", "Accept": "text/html"}


class Anteprima:
    def __init__(self, indirizzo):
        self.indirizzo = indirizzo
        self.titolo = ""
        self.descrizione = ""

    def carica(self):
        risposta = requests.get(self.indirizzo, headers=INTESTAZIONI, timeout=5)
        risposta.raise_for_status()
        pagina = BeautifulSoup(risposta.text, "html.parser")
        if pagina.title:
            self.titolo = pagina.title.get_text(strip=True)
        meta = pagina.find("meta", attrs={"name": "description"})
        if meta:
            self.descrizione = meta.get("content", "")
        if not self.titolo:
            self.titolo = pagina.get_text(" ", strip=True)[:200]
        return self

    def come_dizionario(self):
        return {
            "indirizzo": self.indirizzo,
            "titolo": self.titolo,
            "descrizione": self.descrizione,
        }


@app.post("/chat/anteprima")
def anteprima():
    indirizzo = request.get_json().get("indirizzo", "")
    try:
        scheda = Anteprima(indirizzo).carica()
    except requests.RequestException:
        return jsonify(errore="pagina non disponibile"), 502
    return jsonify(scheda.come_dizionario())
