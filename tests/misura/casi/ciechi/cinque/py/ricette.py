"""Ricerca nel ricettario."""
import tornado.web

RICETTE = [
    {"titolo": "Pasta e ceci", "minuti": 40},
    {"titolo": "Torta di mele", "minuti": 70},
    {"titolo": "Insalata di farro", "minuti": 30},
]


class PaginaHandler(tornado.web.RequestHandler):
    def pagina(self, titolo, corpo):
        self.set_header("Content-Type", "text/html; charset=UTF-8")
        self.write("<!doctype html><html lang='it'><head>")
        self.write(f"<title>{titolo}</title></head><body>")
        self.write(corpo)
        self.finish("</body></html>")


class CercaHandler(PaginaHandler):
    def get(self):
        testo = self.get_query_argument("q", "")
        trovate = [r for r in RICETTE if testo.lower() in r["titolo"].lower()]
        if trovate:
            voci = "".join(f"<li>{r['titolo']} ({r['minuti']} min)</li>" for r in trovate)
            corpo = f"<ul>{voci}</ul>"
        else:
            corpo = f"<p>Nessuna ricetta per <em>{testo}</em>.</p>"
        self.pagina("Ricettario", corpo)


def crea_app():
    return tornado.web.Application([(r"/ricette/cerca", CercaHandler)])
