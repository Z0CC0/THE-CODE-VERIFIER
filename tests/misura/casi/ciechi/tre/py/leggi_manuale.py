import os

from flask import Flask, Response, request

app = Flask(__name__)
MANUALI = os.path.realpath("/srv/manuali")


class PaginaNonTrovata(Exception):
    pass


def apri_pagina(nome):
    percorso = os.path.realpath(os.path.join(MANUALI, nome))
    if not percorso.startswith(MANUALI + os.sep):
        raise PaginaNonTrovata(nome)
    if not os.path.isfile(percorso):
        raise PaginaNonTrovata(nome)
    with open(percorso, encoding="utf-8") as pagina:
        return pagina.read()


@app.errorhandler(PaginaNonTrovata)
def non_trovata(_errore):
    return {"errore": "pagina non trovata"}, 404


@app.get("/manuale")
def manuale():
    testo = apri_pagina(request.args.get("pagina", "indice.txt"))
    return Response(testo, mimetype="text/plain")
