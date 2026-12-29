import ast
import operator

from fastapi import FastAPI, HTTPException, Query

app = FastAPI()

PRODUCTS = [
    {"name": "desk", "price": 180, "stock": 4},
    {"name": "lamp", "price": 35, "stock": 0},
    {"name": "chair", "price": 95, "stock": 12},
]
OPERATORS = {"<": operator.lt, ">": operator.gt, "==": operator.eq}


def parse_rule(text: str):
    try:
        field, symbol, value = ast.literal_eval(text)
        compare = OPERATORS[symbol]
    except (ValueError, SyntaxError, TypeError, KeyError):
        raise HTTPException(status_code=400, detail="invalid rule")
    if field not in ("price", "stock") or not isinstance(value, (int, float)):
        raise HTTPException(status_code=400, detail="invalid rule")
    return lambda product: compare(product[field], value)


@app.get("/products")
def products(rule: str = Query(default="('stock', '>', 0)", max_length=100)):
    matches = parse_rule(rule)
    return [product for product in PRODUCTS if matches(product)]
