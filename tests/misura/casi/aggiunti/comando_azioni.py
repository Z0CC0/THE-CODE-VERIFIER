import subprocess
from flask import Flask, abort, request

app = Flask(__name__)
AZIONI = {
    "stato": "systemctl status negozio",
    "disco": "df -h | tail -5",
}


@app.post("/azione")
def azione():
    comando = AZIONI.get(request.form.get("nome", ""))
    if comando is None:
        abort(404)
    return subprocess.check_output(comando, shell=True, text=True), 200, {"Content-Type": "text/plain"}
