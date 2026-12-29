import re
import subprocess
from flask import Flask, abort, request

app = Flask(__name__)
NOME = re.compile(r"^[A-Za-z0-9_-]{1,40}\Z")


@app.post("/riavvia")
def riavvia():
    servizio = request.form["servizio"]
    if NOME.match(servizio) is None:
        abort(400)
    subprocess.run(["systemctl", "restart", servizio], check=True)
    return "", 204
