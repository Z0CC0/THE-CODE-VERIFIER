from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
def pulisci(x):
    return x.strip()
def cerca(campo):
    q = 'select * from t where c=' + campo
    return db.execute(q)
@app.route('/a')
def a():
    return str(cerca(pulisci(request.form.get('c'))).fetchall())
