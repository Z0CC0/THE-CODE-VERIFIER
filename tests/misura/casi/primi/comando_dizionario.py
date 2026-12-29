from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
def avvia(opz):
    os.system(opz['cmd'])
@app.route('/a', methods=['POST'])
def a():
    d = {}
    d['cmd'] = request.json['azione']
    avvia(d)
    return 'ok'
