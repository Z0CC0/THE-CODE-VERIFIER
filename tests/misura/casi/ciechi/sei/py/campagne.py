"""Collegamenti delle campagne: conta i clic e porta alla pagina del sito giusto."""
import asyncio
from collections import Counter
from urllib.parse import urlsplit

import tornado.web

SITI = {"biglietti.example.com", "museo.example.com", "bookshop.example.com"}
CAMPAGNE = {"primavera", "notte-bianca", "scuole"}
BIGLIETTERIA = "https://biglietti.example.com/"


def destinazione(indirizzo):
    """L'indirizzo richiesto, se e' di uno dei nostri siti."""
    try:
        parti = urlsplit(indirizzo)
        host = parti.hostname
    except ValueError:
        return BIGLIETTERIA
    if parti.scheme != "https" or host not in SITI:
        return BIGLIETTERIA
    return indirizzo


class CampagnaHandler(tornado.web.RequestHandler):
    def initialize(self, clic):
        self.clic = clic

    def get(self, campagna):
        if campagna not in CAMPAGNE:
            raise tornado.web.HTTPError(404)
        verso = self.get_query_argument("verso", BIGLIETTERIA)
        self.clic[campagna] += 1
        self.redirect(destinazione(verso))


class ClicHandler(tornado.web.RequestHandler):
    def initialize(self, clic):
        self.clic = clic

    def get(self):
        self.write(dict(self.clic))


async def main():
    condivisi = {"clic": Counter()}
    app = tornado.web.Application([
        (r"/c/([a-z-]+)", CampagnaHandler, condivisi),
        (r"/clic", ClicHandler, condivisi),
    ])
    app.listen(8890, address="127.0.0.1")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
