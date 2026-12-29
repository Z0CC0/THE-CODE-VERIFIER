from flask import Flask, redirect, request

app = Flask(__name__)


@app.post("/entra")
def entra():
    return redirect(request.args.get("poi") or "/")
