import os
from flask import Flask, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ["CHIAVE"]

UTENTI = {"demo": generate_password_hash("demo-password")}


@app.post("/login")
def login():
    nome = request.form.get("username", "")
    password = request.form.get("password", "")
    if nome not in UTENTI or not check_password_hash(UTENTI[nome], password):
        return "Credenziali errate", 401
    session["utente"] = nome
    destinazione = request.args.get("next", "/area-riservata")
    if not destinazione.startswith("/"):
        destinazione = "/area-riservata"
    return redirect(destinazione)
