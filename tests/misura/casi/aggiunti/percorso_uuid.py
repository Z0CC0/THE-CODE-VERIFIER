import uuid
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()


@app.get("/allegati")
def allegato(codice: str):
    try:
        codice = str(uuid.UUID(codice))
    except ValueError:
        raise HTTPException(400) from None
    return FileResponse(f"/srv/allegati/{codice}.pdf")
