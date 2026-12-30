"""Pagina d'invito a un evento, con il nome dell'ospite nel saluto."""
from dataclasses import dataclass

from flask import Flask, abort, render_template_string, request
from markupsafe import escape

app = Flask(__name__)

CORNICE = """<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>{{ evento.titolo }}</title></head>
<body>
%s
<p>Ti aspettiamo il {{ evento.giorno }} presso {{ evento.luogo }}.</p>
</body>
</html>"""


@dataclass(frozen=True)
class Evento:
    titolo: str
    giorno: str
    luogo: str


EVENTI = {
    "apertura": Evento("Apertura della stagione", "12 aprile", "Teatro Grande"),
    "laboratorio": Evento("Laboratorio di ceramica", "3 maggio", "Sala B"),
}


def saluto(ospite, accompagnatori):
    righe = [f"<h1>Ciao {escape(ospite)}!</h1>"]
    if accompagnatori:
        righe.append(f"<p>Con te: {escape(accompagnatori)}</p>")
    return "\n".join(righe)


@app.get("/inviti/<codice>")
def invito(codice):
    evento = EVENTI.get(codice)
    if evento is None:
        abort(404)
    ospite = request.args.get("ospite", "ospite")
    accompagnatori = request.args.get("con", "")
    pagina = CORNICE % saluto(ospite, accompagnatori)
    return render_template_string(pagina, evento=evento)
