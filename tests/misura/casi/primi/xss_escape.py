from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
@app.route('/x')
def x():
    return '<h1>Ciao ' + html.escape(request.args['n']) + '</h1>'
