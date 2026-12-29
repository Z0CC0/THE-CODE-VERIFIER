import os
from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
CARTELLA = "/srv/caricati"


@app.post("/carica")
def carica():
    file = request.files["file"]
    nome = secure_filename(file.filename)
    file.save(os.path.join(CARTELLA, nome))
    with open(os.path.join(CARTELLA, nome), "rb") as f:
        return {"byte": len(f.read())}
