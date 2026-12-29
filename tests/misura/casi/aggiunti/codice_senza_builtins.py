from flask import Flask, request

app = Flask(__name__)


@app.post("/calcola")
def calcola():
    formula = request.form["formula"]
    return {"risultato": eval(formula, {"__builtins__": {}}, {})}
