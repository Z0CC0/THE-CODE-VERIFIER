from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
SITI = {'a': 'https://a.example', 'b': 'https://b.example'}
@app.route('/g')
def g():
    return requests.get(SITI[request.args['s']], timeout=5).text
