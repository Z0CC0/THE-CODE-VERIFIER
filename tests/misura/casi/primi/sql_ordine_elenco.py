from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/a')
def a():
    o = request.args.get('ordina', 'nome')
    if o not in ('nome', 'data'):
        o = 'nome'
    return str(db.execute('select * from t order by {}'.format(o)).fetchall())
