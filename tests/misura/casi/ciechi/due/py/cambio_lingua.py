import re

from flask import Blueprint, redirect, request

lingua = Blueprint("lingua", __name__)

PERCORSO_INTERNO = re.compile(r"/(?:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)?")


@lingua.get("/lingua/<any(it, en, fr):codice>")
def imposta(codice):
    ritorno = request.args.get("ritorno", "/")
    if PERCORSO_INTERNO.fullmatch(ritorno) is None:
        ritorno = "/"
    risposta = redirect(ritorno)
    risposta.set_cookie("lingua", codice, max_age=31_536_000, samesite="Lax")
    return risposta
