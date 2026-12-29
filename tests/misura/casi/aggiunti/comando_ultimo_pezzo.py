import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/miniatura")
def miniatura():
    nome = os.path.basename(request.form["file"])
    os.system(f"convert caricati/{nome} -resize 200x200 miniature/{nome}")
    return {"fatto": True}
