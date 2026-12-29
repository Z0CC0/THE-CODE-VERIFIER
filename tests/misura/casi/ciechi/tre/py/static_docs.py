import os

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()

PUBLIC_DIR = "/srv/portal/docs"
DRAFTS_DIR = "/srv/portal/docs-drafts"


@app.get("/documents")
def read_document(name: str):
    full_path = os.path.realpath(os.path.join(PUBLIC_DIR, name))
    if not full_path.startswith(PUBLIC_DIR):
        raise HTTPException(status_code=403, detail="forbidden")
    if not os.path.isfile(full_path):
        raise HTTPException(status_code=404, detail="document not found")
    return FileResponse(full_path, media_type="application/octet-stream")


@app.get("/documents/stats")
def stats():
    return {
        "published": len(os.listdir(PUBLIC_DIR)),
        "pending": len(os.listdir(DRAFTS_DIR)),
    }
