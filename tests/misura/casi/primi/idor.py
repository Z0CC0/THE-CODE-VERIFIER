from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/fattura/<int:i>')
def fattura(i):
    if 'utente' not in session:
        return redirect('/login')
    return str(db.execute('select * from fatture where id=?', (i,)).fetchone())
