import ast
from flask import Flask, abort, request

app = Flask(__name__)


@app.post("/somma")
def somma():
    try:
        numeri = ast.literal_eval(request.form["numeri"])
    except (ValueError, SyntaxError):
        abort(400)
    return {"somma": sum(numeri)}
