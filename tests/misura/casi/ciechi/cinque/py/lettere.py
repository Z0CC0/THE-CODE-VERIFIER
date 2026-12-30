"""Editor delle lettere ai clienti: mostra l'anteprima del modello in scrittura."""
from bottle import Bottle, HTTPError, request
from mako.exceptions import MakoException
from mako.template import Template

app = Bottle()

CLIENTE_DI_PROVA = {
    "nome": "Cliente di prova",
    "citta": "Bologna",
    "saldo": 125.5,
}


class Lettera:
    def __init__(self, oggetto, corpo):
        self.oggetto = oggetto
        self.corpo = corpo

    def componi(self, cliente):
        return {
            "oggetto": self._riempi(self.oggetto, cliente),
            "corpo": self._riempi(self.corpo, cliente),
        }

    @staticmethod
    def _riempi(testo, cliente):
        return Template(text=testo).render(**cliente)


@app.post("/lettere/anteprima")
def anteprima():
    dati = request.json or {}
    lettera = Lettera(dati.get("oggetto", ""), dati.get("corpo", ""))
    try:
        return lettera.componi(CLIENTE_DI_PROVA)
    except (MakoException, NameError) as errore:
        raise HTTPError(400, f"modello non valido: {type(errore).__name__}")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8092)
