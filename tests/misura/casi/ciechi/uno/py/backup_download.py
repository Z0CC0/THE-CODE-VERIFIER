import os

from flask import Flask, abort, request, send_file

app = Flask(__name__)

BACKUP_DIR = "/srv/backups"


def controlla_nome(nome):
    if ".." in nome:
        raise ValueError("percorso non ammesso")
    return nome


@app.route("/backup/scarica")
def scarica_backup():
    try:
        nome = controlla_nome(request.args.get("nome", ""))
    except ValueError:
        abort(400)
    completo = os.path.join(BACKUP_DIR, nome)
    if not os.path.isfile(completo):
        abort(404)
    return send_file(completo, as_attachment=True)
