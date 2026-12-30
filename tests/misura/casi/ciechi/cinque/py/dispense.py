"""Scarico delle dispense dei corsi."""
from pathlib import Path

from flask import Blueprint, Flask, abort, request, send_file

CARTELLA = Path("/srv/corsi/dispense").resolve()
ESTENSIONI = {".pdf", ".epub", ".zip"}

corsi = Blueprint("corsi", __name__, url_prefix="/corsi")


def trova_dispensa(nome):
    try:
        percorso = (CARTELLA / nome).resolve()
    except (OSError, ValueError):
        return None
    if not percorso.is_relative_to(CARTELLA):
        return None
    if percorso.suffix.lower() not in ESTENSIONI or not percorso.is_file():
        return None
    return percorso


@corsi.get("/dispensa")
def scarica():
    nome = request.args.get("nome", "")
    percorso = trova_dispensa(nome)
    if percorso is None:
        abort(404)
    return send_file(percorso, as_attachment=True, download_name=percorso.name)


def crea_app():
    app = Flask(__name__)
    app.register_blueprint(corsi)
    return app
