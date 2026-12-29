import ast
import operator

from flask import Flask, jsonify, request

app = Flask(__name__)

OPERAZIONI = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}


def valuta(nodo):
    if isinstance(nodo, ast.Constant) and type(nodo.value) in (int, float):
        return float(nodo.value)
    if isinstance(nodo, ast.BinOp) and type(nodo.op) in OPERAZIONI:
        return OPERAZIONI[type(nodo.op)](valuta(nodo.left), valuta(nodo.right))
    raise ValueError("espressione non supportata")


@app.get("/calcola")
def calcola():
    testo = request.args.get("expr", "")[:200]
    try:
        risultato = valuta(ast.parse(testo, mode="eval").body)
    except (ValueError, SyntaxError, ZeroDivisionError):
        return jsonify(errore="espressione non valida"), 400
    return jsonify(risultato=risultato)
