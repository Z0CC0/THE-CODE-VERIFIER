from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/a')
def a():
    h = request.args['h']
    if not re.fullmatch(r'[a-z0-9.]+', h):
        return 'no'
    return subprocess.check_output(['ping', '-n', '1', h])
