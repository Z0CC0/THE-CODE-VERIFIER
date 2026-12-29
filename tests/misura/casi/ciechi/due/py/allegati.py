import os

from flask import Blueprint, abort, request, send_file

allegati = Blueprint("allegati", __name__)
BASE = "/srv/crm/allegati"


@allegati.get("/allegati")
def scarica():
    richiesto = request.args.get("nome", "")
    completo = os.path.realpath(os.path.join(BASE, richiesto))
    if not completo.startswith(BASE):
        abort(403)
    if not os.path.isfile(completo):
        abort(404)
    return send_file(completo, as_attachment=True)
