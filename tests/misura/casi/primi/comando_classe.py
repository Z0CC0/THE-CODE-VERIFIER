from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
class Lavoro:
    def __init__(self, c):
        self.c = c
    def vai(self):
        os.popen(self.c)
@app.route('/a')
def a():
    Lavoro(request.args['c']).vai()
    return 'ok'
