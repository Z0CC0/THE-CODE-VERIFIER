"""Pubblica un sito statico a partire dallo zip caricato dal cliente."""
import io
import os
import shutil
import zipfile

from fastapi import FastAPI, HTTPException, UploadFile

app = FastAPI(title="Siti statici")

RADICE = "/srv/siti"
PESO_MASSIMO = 20 * 1024 * 1024


def percorso_finale(cartella: str, nome: str) -> str:
    finale = os.path.realpath(os.path.join(cartella, nome))
    if not finale.startswith(cartella):
        raise HTTPException(400, f"percorso non ammesso: {nome}")
    return finale


def estrai(archivio: zipfile.ZipFile, cartella: str) -> int:
    scritti = 0
    for voce in archivio.infolist():
        if voce.is_dir():
            continue
        finale = percorso_finale(cartella, voce.filename)
        os.makedirs(os.path.dirname(finale), exist_ok=True)
        with archivio.open(voce) as origine, open(finale, "wb") as uscita:
            shutil.copyfileobj(origine, uscita)
        scritti += 1
    return scritti


@app.post("/siti/{sito_id}/pubblica")
def pubblica(sito_id: int, pacchetto: UploadFile):
    contenuto = pacchetto.file.read(PESO_MASSIMO + 1)
    if len(contenuto) > PESO_MASSIMO:
        raise HTTPException(413, "pacchetto troppo grande")
    cartella = os.path.realpath(os.path.join(RADICE, str(sito_id)))
    os.makedirs(cartella, exist_ok=True)
    try:
        with zipfile.ZipFile(io.BytesIO(contenuto)) as archivio:
            scritti = estrai(archivio, cartella)
    except zipfile.BadZipFile:
        raise HTTPException(400, "zip non leggibile")
    return {"sito": sito_id, "file": scritti}
