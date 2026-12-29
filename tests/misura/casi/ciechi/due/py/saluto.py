from flask import Blueprint, request
from markupsafe import escape

pubblico = Blueprint("pubblico", __name__)


@pubblico.get("/benvenuto")
def benvenuto():
    nome = request.args.get("nome", "ospite")
    pagina = (
        "<!doctype html><html lang='it'><body>"
        f"<h1>Benvenuto, {escape(nome)}</h1>"
        "<p><a href='/area-riservata'>Entra</a></p>"
        "</body></html>"
    )
    return pagina
