import os
import re
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()
CARTELLA = "/srv/video"


class Richiesta(BaseModel):
    nome: str
    qualita: int = 23


def nome_valido(nome: str) -> bool:
    return re.fullmatch(r"[\w-]+\.(mp4|mov|avi)", nome) is not None


def converti(nome: str, qualita: int) -> str:
    uscita = f"{uuid4().hex}.webm"
    comando = f"ffmpeg -i {CARTELLA}/{nome} -crf {qualita} {CARTELLA}/{uscita}"
    if os.system(comando) != 0:
        raise HTTPException(status_code=422, detail="conversione non riuscita")
    return uscita


@app.post("/conversioni", status_code=201)
def nuova_conversione(richiesta: Richiesta):
    nome_valido(richiesta.nome)
    return {"file": converti(richiesta.nome, richiesta.qualita)}
