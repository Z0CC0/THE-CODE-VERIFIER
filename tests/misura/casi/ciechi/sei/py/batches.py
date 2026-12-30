import os
import sqlite3

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)

DATABASE = os.environ.get("BATCHES_DB", "batches.db")
STATES = {"open": "expires_on >= date('now')", "expired": "expires_on < date('now')"}


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def batches_by_code(codes, state=None):
    if not codes:
        return []
    placeholders = ", ".join("?" for _ in codes)
    query = f"SELECT code, product, quantity, expires_on FROM batches WHERE code IN ({placeholders})"
    if state is not None:
        query += f" AND {STATES[state]}"
    return db().execute(query + " ORDER BY expires_on", codes).fetchall()


@app.get("/batches")
def list_batches():
    """/batches?code=A12&code=B07&state=expired"""
    codes = request.args.getlist("code")
    state = request.args.get("state")
    if len(codes) > 200 or (state is not None and state not in STATES):
        abort(400)
    return jsonify([dict(row) for row in batches_by_code(codes, state)])
