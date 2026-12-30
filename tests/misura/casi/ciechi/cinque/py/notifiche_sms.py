"""Testi degli SMS: ogni negozio scrive il suo, con i segnaposti $nome, $ordine e $ritiro."""
from string import Template

import tornado.web

LUNGHEZZA_MASSIMA = 320
ESEMPIO = {"nome": "Cliente", "ordine": "A-1042", "ritiro": "domani dalle 9"}


class TestoSms:
    def __init__(self, testo):
        self.modello = Template(testo)

    def riempi(self, dati):
        return self.modello.safe_substitute(dati)

    def parti(self, dati):
        lunghezza = len(self.riempi(dati))
        return 1 if lunghezza <= 160 else -(-lunghezza // 153)


class AnteprimaHandler(tornado.web.RequestHandler):
    def post(self):
        testo = self.get_body_argument("testo", "")
        if not testo or len(testo) > LUNGHEZZA_MASSIMA:
            raise tornado.web.HTTPError(400, "testo mancante o troppo lungo")
        cliente = {
            chiave: self.get_body_argument(chiave, valore)[:60]
            for chiave, valore in ESEMPIO.items()
        }
        sms = TestoSms(testo)
        self.write({"anteprima": sms.riempi(cliente), "parti": sms.parti(cliente)})


def crea_app():
    return tornado.web.Application([(r"/sms/anteprima", AnteprimaHandler)])
