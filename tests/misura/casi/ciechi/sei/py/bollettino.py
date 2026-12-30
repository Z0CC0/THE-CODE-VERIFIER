"""Bollettino meteo: ogni redazione scrive il proprio testo con i segnaposto $..."""
from string import Template

from flask import Flask, Response, abort, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

LETTURE = {
    "costa": {"minima": 12.4, "massima": 19.8, "vento": 22, "cielo": "poco nuvoloso"},
    "valle": {"minima": 3.1, "massima": 11.0, "vento": 6, "cielo": "nebbia al mattino"},
}
PREDEFINITO = "Zona $zona: $cielo, minima $minima, massima $massima, vento $vento km/h."


def valori_zona(zona):
    letture = LETTURE[zona]
    return {
        "zona": zona.capitalize(),
        "cielo": letture["cielo"],
        "minima": f"{letture['minima']:.1f} C",
        "massima": f"{letture['massima']:.1f} C",
        "vento": str(letture["vento"]),
    }


def componi(modello, zone):
    testo = Template(modello)
    return "\n".join(testo.safe_substitute(valori_zona(z)) for z in zone)


@app.post("/bollettino")
def bollettino():
    modello = request.form.get("modello") or PREDEFINITO
    zone = list(dict.fromkeys(request.form.getlist("zona"))) or list(LETTURE)
    if len(modello) > 2000 or any(z not in LETTURE for z in zone):
        abort(400)
    risposta = Response(componi(modello, zone), mimetype="text/plain")
    risposta.headers["X-Content-Type-Options"] = "nosniff"
    return risposta
