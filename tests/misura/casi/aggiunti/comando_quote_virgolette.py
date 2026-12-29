import shlex
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.post("/cerca")
def cerca():
    testo = shlex.quote(request.form["testo"])
    esito = subprocess.run(f'grep -rn -- "{testo}" note | head -50', shell=True, capture_output=True, text=True)
    return esito.stdout, 200, {"Content-Type": "text/plain"}
