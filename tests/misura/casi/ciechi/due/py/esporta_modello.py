from flask import Blueprint, jsonify, request
from marshmallow import Schema, ValidationError, fields, validate

modelli = Blueprint("modelli", __name__)


class RichiestaModello(Schema):
    codice = fields.String(
        required=True,
        validate=[validate.Length(max=40), validate.Regexp(r"\A[a-zA-Z0-9_-]+\Z")],
    )
    lingua = fields.String(load_default="it", validate=validate.OneOf(["it", "en", "de"]))


@modelli.get("/modelli")
def leggi_modello():
    try:
        dati = RichiestaModello().load(request.args)
    except ValidationError as errore:
        return jsonify(errori=errore.messages), 400

    percorso = f"/srv/posta/modelli/{dati['lingua']}/{dati['codice']}.txt"
    try:
        with open(percorso, encoding="utf-8") as fh:
            return jsonify(testo=fh.read())
    except FileNotFoundError:
        return jsonify(errore="modello non trovato"), 404
