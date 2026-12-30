"""Anteprima dei cartellini da stampare per le sale."""
from bottle import Bottle, request, template

app = Bottle()

FORMATI = {"a6": "105mm", "a5": "148mm", "a4": "210mm"}

INTESTAZIONE = """<!doctype html>
<html lang="it"><head><meta charset="utf-8"><title>Cartellino</title></head>
<body style="width: {{larghezza}}">
"""

CORPO = """
<p class="autore">{{autore}}</p>
<p class="descrizione">{{descrizione}}</p>
</body></html>
"""


def cartellino(titolo, formato, **campi):
    pagina = INTESTAZIONE + "<h1>" + titolo + "</h1>" + CORPO
    return template(pagina, larghezza=FORMATI.get(formato, FORMATI["a6"]), **campi)


@app.post("/cartellini/anteprima")
def anteprima():
    modulo = request.forms
    return cartellino(
        modulo.getunicode("titolo", "Senza titolo"),
        modulo.get("formato", "a6"),
        autore=modulo.getunicode("autore", ""),
        descrizione=modulo.getunicode("descrizione", ""),
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8086)
