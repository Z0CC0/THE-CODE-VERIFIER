"""Controllo dei codici letti dallo scanner al rientro dei prestiti fra laboratori."""
import asyncio
import json
import re

import tornado.web

# LAB-12-4471, CHIM-3-90-12/B ...
CODICE = re.compile(r"[A-Z]{2,4}(?:-[0-9]{1,6})+(?:/[A-Z])?")
MASSIMO_CODICI = 500


def separa(codici):
    validi, scartati = [], []
    for grezzo in codici:
        codice = grezzo.strip().upper()
        if CODICE.fullmatch(codice):
            reparto, _, resto = codice.partition("-")
            validi.append({"reparto": reparto, "numero": resto})
        else:
            scartati.append(grezzo[:30])
    return validi, scartati


class RientroHandler(tornado.web.RequestHandler):
    def post(self):
        try:
            codici = json.loads(self.request.body)["codici"]
        except (ValueError, KeyError, TypeError):
            raise tornado.web.HTTPError(400)
        if not isinstance(codici, list) or len(codici) > MASSIMO_CODICI:
            raise tornado.web.HTTPError(400)
        validi, scartati = separa(c for c in codici if isinstance(c, str))
        self.write({"validi": validi, "scartati": scartati})


async def main():
    app = tornado.web.Application([(r"/rientri", RientroHandler)])
    app.listen(8891, address="127.0.0.1", max_body_size=256 * 1024)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
