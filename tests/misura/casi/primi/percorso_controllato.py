from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/f')
def f():
    b = os.path.realpath('dati')
    p = os.path.realpath(os.path.join(b, request.args['n']))
    if os.path.commonpath([b, p]) != b:
        return 'no'
    return send_file(p)
