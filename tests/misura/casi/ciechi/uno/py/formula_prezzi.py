from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/pricing/simulate")
def simulate():
    payload = request.get_json(force=True)
    formula = payload.get("formula", "base * qty")
    context = {
        "base": float(payload.get("base", 10)),
        "qty": int(payload.get("qty", 1)),
    }
    try:
        price = eval(formula, {"__builtins__": {}}, context)
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(price=price)
