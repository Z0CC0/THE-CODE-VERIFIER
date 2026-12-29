import os
import sqlite3
from contextlib import closing

from flask import Flask, redirect, render_template, request, session
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.secret_key = os.environ["APP_SECRET_KEY"]


def find_user(email):
    with closing(sqlite3.connect("users.db")) as conn:
        return conn.execute(
            "SELECT id, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()


def destination(params, default):
    return params.get("next") or default


@app.get("/login")
def login_form():
    return render_template("login.html")


@app.post("/login")
def login():
    user = find_user(request.form.get("email", ""))
    if user is None or not check_password_hash(user[1], request.form.get("password", "")):
        return render_template("login.html", failed=True), 401
    session.clear()
    session["user_id"] = user[0]
    return redirect(destination(request.args, "/dashboard"))
