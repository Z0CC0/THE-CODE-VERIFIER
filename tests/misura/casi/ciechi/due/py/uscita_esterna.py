from urllib.parse import urlparse

from flask import Blueprint, abort, redirect, request

esterni = Blueprint("esterni", __name__)


@esterni.get("/vai")
def vai():
    meta = request.args.get("u", "")
    analisi = urlparse(meta)
    if analisi.scheme not in ("http", "https"):
        abort(400)
    if "example.com" not in analisi.netloc:
        abort(403, "destinazione non consentita")
    return redirect(meta, code=302)
