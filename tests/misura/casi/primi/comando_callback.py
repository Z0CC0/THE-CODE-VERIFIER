from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
def esegui(c):
    os.system(c)
AZIONI = {'lancia': esegui}
@app.route('/a', methods=['POST'])
def a():
    AZIONI['lancia'](request.json['x'])
    return 'ok'
