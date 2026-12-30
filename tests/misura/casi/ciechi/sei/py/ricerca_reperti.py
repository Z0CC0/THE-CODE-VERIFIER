import json
import os
import re
from dataclasses import dataclass

from fastapi import FastAPI, HTTPException, Query

app = FastAPI(title="Catalogo reperti")


@dataclass
class Reperto:
    inventario: int
    nome: str
    descrizione: str


def carica_catalogo() -> list[Reperto]:
    percorso = os.environ.get("CATALOGO", "catalogo.json")
    with open(percorso, encoding="utf-8") as f:
        return [Reperto(**voce) for voce in json.load(f)]


class Ricerca:
    def __init__(self, testo: str, maiuscole: bool):
        self.espressione = re.compile(testo, 0 if maiuscole else re.IGNORECASE)

    def corrisponde(self, reperto: Reperto) -> bool:
        return any(
            self.espressione.search(campo)
            for campo in (reperto.nome, reperto.descrizione)
        )


@app.get("/reperti")
def cerca(q: str = Query(min_length=2), maiuscole: bool = False):
    """Ricerca nel catalogo; `q` puo' essere un'espressione regolare."""
    try:
        ricerca = Ricerca(q, maiuscole)
    except re.error:
        raise HTTPException(status_code=400, detail="Ricerca non valida")
    trovati = [r for r in carica_catalogo() if ricerca.corrisponde(r)]
    return {"totale": len(trovati), "reperti": trovati[:50]}
