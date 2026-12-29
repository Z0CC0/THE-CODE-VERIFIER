from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/t', methods=['POST'])
def t():
    tarfile.open(fileobj=request.files['f'].stream).extractall('dati', filter='fully_trusted')
    return 'ok'
