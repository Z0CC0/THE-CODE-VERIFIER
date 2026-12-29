from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
def cerca(n):
    return db.execute('select * from t where id=%d' % n)
@app.route('/a')
def a():
    return str(cerca(int(request.args['n'])).fetchall())
