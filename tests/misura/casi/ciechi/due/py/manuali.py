from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

router = APIRouter()
CARTELLA = Path("/srv/portale/manuali").resolve()


@router.get("/manuali")
def scarica_manuale(nome: str):
    bersaglio = (CARTELLA / nome).resolve()
    if not bersaglio.is_relative_to(CARTELLA):
        raise HTTPException(status_code=403, detail="percorso non consentito")
    if not bersaglio.is_file():
        raise HTTPException(status_code=404, detail="manuale inesistente")
    return FileResponse(bersaglio, filename=bersaglio.name)
