from flask import Flask, request, redirect, send_file, session
import os, sqlite3, subprocess, pickle, yaml, hashlib, requests, re, tarfile, html
app = Flask(__name__)
db = sqlite3.connect('a.db')
def salva(nome, password):
    db.execute('insert into u values(?,?)', (nome, hashlib.md5(password.encode()).hexdigest()))
