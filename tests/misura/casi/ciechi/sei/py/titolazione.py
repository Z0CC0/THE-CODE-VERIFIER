"""Calcolo dei risultati di titolazione a partire dalla formula scritta dal tecnico."""
import ast
import math

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Laboratorio acque")

FUNZIONI = {
    "sqrt": math.sqrt,
    "log10": math.log10,
    "round": round,
    "min": min,
    "max": max,
}


class Richiesta(BaseModel):
    formula: str = Field(max_length=300)
    letture: dict[str, float]


def nomi_ammessi(albero: ast.AST, ammessi: set[str]) -> bool:
    for nodo in ast.walk(albero):
        if isinstance(nodo, ast.Name) and nodo.id not in ammessi:
            return False
        if isinstance(nodo, (ast.Lambda, ast.NamedExpr, ast.Await)):
            return False
    return True


def calcola(formula: str, letture: dict[str, float]) -> float:
    albero = ast.parse(formula, mode="eval")
    # nella formula possono comparire solo le letture e le funzioni della tabella
    if not nomi_ammessi(albero, set(FUNZIONI) | set(letture)):
        raise ValueError("nome sconosciuto nella formula")
    codice = compile(albero, "<formula>", "eval")
    return eval(codice, {"__builtins__": {}}, {**FUNZIONI, **letture})


@app.post("/titolazioni/calcolo")
def esegui_calcolo(richiesta: Richiesta) -> dict:
    try:
        risultato = calcola(richiesta.formula, richiesta.letture)
    except (SyntaxError, ValueError, ZeroDivisionError):
        raise HTTPException(status_code=422, detail="Formula non valida")
    return {"formula": richiesta.formula, "risultato": float(risultato)}
