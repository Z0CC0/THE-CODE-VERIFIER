import subprocess
import tempfile

from flask import Flask, abort, request, send_file

app = Flask(__name__)

PROGETTI = {
    "sito": "/srv/progetti/sito",
    "api": "/srv/progetti/api",
    "docs": "/srv/progetti/docs",
}


@app.post("/archivio")
def crea_archivio():
    scelta = request.form.get("progetto")
    if scelta not in PROGETTI:
        abort(400, "progetto sconosciuto")
    destinazione = tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False).name
    subprocess.run(
        ["tar", "-czf", destinazione, "-C", PROGETTI[scelta], "."],
        check=True,
    )
    return send_file(destinazione, as_attachment=True, download_name=f"{scelta}.tar.gz")
