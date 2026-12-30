import re
from datetime import time

import yaml
from bottle import Bottle, HTTPResponse, request

app = Bottle()

LIMITE = 8 * 1024
ORARIO = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")


class LettoreOrari(yaml.SafeLoader):
    """Legge le tabelle delle linee, con in piu' il tipo !orario."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("i riferimenti non sono ammessi")
        return super().compose_node(parent, index)


def costruisci_orario(lettore, nodo):
    trovato = ORARIO.fullmatch(lettore.construct_scalar(nodo))
    if trovato is None:
        raise yaml.YAMLError("orario non valido")
    return time(int(trovato[1]), int(trovato[2]))


LettoreOrari.add_constructor("!orario", costruisci_orario)


def riassumi(tabella):
    corse = tabella["corse"]
    partenze = sorted(c["partenza"] for c in corse if isinstance(c["partenza"], time))
    return {
        "linea": str(tabella["linea"]),
        "corse": len(corse),
        "prima": partenze[0].isoformat("minutes"),
        "ultima": partenze[-1].isoformat("minutes"),
    }


@app.post("/linee/anteprima")
def anteprima():
    grezzo = request.body.read(LIMITE + 1)
    if len(grezzo) > LIMITE:
        return HTTPResponse(status=413)
    try:
        tabella = yaml.load(grezzo.decode("utf-8"), Loader=LettoreOrari)
        return riassumi(tabella)
    except (yaml.YAMLError, ValueError, TypeError, LookupError, RecursionError):
        return HTTPResponse(status=400, body="Tabella non valida")
