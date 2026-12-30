"""Prova dei modelli di estrazione: l'utente incolla un testo e scrive l'espressione."""
import re

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Estrattore")

RISULTATI_MASSIMI = 100


class Prova(BaseModel):
    modello: str = Field(min_length=1, max_length=40)
    testo: str = Field(max_length=2000)
    ignora_maiuscole: bool = False


def compila(prova: Prova) -> re.Pattern[str]:
    opzioni = re.MULTILINE
    if prova.ignora_maiuscole:
        opzioni |= re.IGNORECASE
    try:
        espressione = re.compile(prova.modello, opzioni)
    except re.error as errore:
        raise HTTPException(422, f"espressione non valida: {errore}")
    if espressione.groups > 3:
        raise HTTPException(422, "troppi gruppi")
    return espressione


@app.post("/estrattore/prova")
def prova_modello(prova: Prova):
    espressione = compila(prova)
    trovati = []
    for corrispondenza in espressione.finditer(prova.testo):
        trovati.append({
            "inizio": corrispondenza.start(),
            "testo": corrispondenza.group(0),
        })
        if len(trovati) >= RISULTATI_MASSIMI:
            break
    return {"trovati": trovati}
