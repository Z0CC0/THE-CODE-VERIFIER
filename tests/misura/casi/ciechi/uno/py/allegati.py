import os
from pathlib import Path

from flask import Flask, abort, send_from_directory, session

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["CHIAVE"]

CARTELLA_ALLEGATI = Path(__file__).parent / "allegati"


@app.route("/messaggi/allegato/<path:nome_file>")
def scarica_allegato(nome_file):
    if "utente_id" not in session:
        abort(401)
    return send_from_directory(CARTELLA_ALLEGATI, nome_file, as_attachment=True)
