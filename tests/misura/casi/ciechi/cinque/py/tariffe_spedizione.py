"""Tariffe di spedizione: il corriere scrive la formula, noi la applichiamo al collo."""
import ast
import math

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Tariffe")

NODI_AMMESSI = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Name, ast.Load,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.USub,
)


class Collo(BaseModel):
    larghezza: float = Field(gt=0, le=500)
    altezza: float = Field(gt=0, le=500)
    peso: float = Field(gt=0, le=2000)


class Richiesta(BaseModel):
    formula: str = Field(min_length=1, max_length=200)
    collo: Collo


def prepara(formula: str, nomi: set[str]):
    albero = ast.parse(formula, mode="eval")
    for nodo in ast.walk(albero):
        if not isinstance(nodo, NODI_AMMESSI):
            raise ValueError(f"elemento non previsto: {type(nodo).__name__}")
        if isinstance(nodo, ast.Constant) and type(nodo.value) not in (int, float):
            raise ValueError("sono ammessi solo numeri")
        if isinstance(nodo, ast.Name) and nodo.id not in nomi:
            raise ValueError(f"nome sconosciuto: {nodo.id}")
    return compile(albero, "<tariffa>", "eval")


def applica(formula: str, collo: Collo) -> float:
    misure = collo.model_dump()
    codice = prepara(formula, set(misure))
    risultato = float(eval(codice, {"__builtins__": {}}, misure))
    if not math.isfinite(risultato):
        raise ValueError("risultato fuori scala")
    return round(risultato, 2)


@app.post("/tariffe/prova")
def prova_tariffa(richiesta: Richiesta):
    try:
        prezzo = applica(richiesta.formula, richiesta.collo)
    except (ValueError, SyntaxError, ArithmeticError):
        raise HTTPException(status_code=422, detail="formula non valida")
    return {"prezzo": prezzo}
