"""Rubrica dei contatti aziendali."""
import sqlite3

import tornado.web

COLONNE = {"cognome", "nome", "reparto", "interno"}


class Rubrica:
    def __init__(self, percorso):
        self.connessione = sqlite3.connect(percorso)
        self.connessione.row_factory = sqlite3.Row

    def elenco(self, reparto, ordine):
        sql = "SELECT id, nome, cognome, reparto, interno FROM contatti"
        parametri = []
        if reparto:
            sql += " WHERE reparto = ?"
            parametri.append(reparto)
        sql += f" ORDER BY {ordine} LIMIT 200"
        return [dict(riga) for riga in self.connessione.execute(sql, parametri)]


def leggi_ordine(testo):
    """Accetta «cognome» oppure «cognome desc»."""
    parti = testo.split()
    if not parti or parti[0].lower() not in COLONNE:
        raise tornado.web.HTTPError(400, "ordinamento non valido")
    return testo


class ContattiHandler(tornado.web.RequestHandler):
    def initialize(self, rubrica):
        self.rubrica = rubrica

    def get(self):
        ordine = leggi_ordine(self.get_query_argument("ordine", "cognome"))
        reparto = self.get_query_argument("reparto", None)
        self.write({"contatti": self.rubrica.elenco(reparto, ordine)})


def crea_app(percorso="rubrica.db"):
    rubrica = Rubrica(percorso)
    return tornado.web.Application([
        (r"/contatti", ContattiHandler, {"rubrica": rubrica}),
    ])
