"""Download delle dispense, divise per materia."""
import os
from enum import Enum
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()

RADICE = Path(os.environ.get("DISPENSE_DIR", "/srv/scuola/dispense"))


class Materia(str, Enum):
    storia = "storia"
    chimica = "chimica"
    latino = "latino"


def pubblicate(materia: Materia) -> list[Path]:
    cartella = RADICE / materia.value
    if not cartella.is_dir():
        return []
    return sorted(
        p for p in cartella.iterdir()
        if p.is_file() and not p.is_symlink() and p.suffix == ".pdf"
    )


def trova(materia: Materia, nome: str) -> Path | None:
    return next((p for p in pubblicate(materia) if p.name == nome), None)


@app.get("/dispense/{materia}")
def elenco(materia: Materia) -> list[str]:
    return [p.name for p in pubblicate(materia)]


@app.get("/dispense/{materia}/scarica")
def scarica(materia: Materia, nome: str):
    dispensa = trova(materia, nome)
    if dispensa is None:
        raise HTTPException(status_code=404, detail="Dispensa non trovata")
    return FileResponse(dispensa, media_type="application/pdf", filename=dispensa.name)
