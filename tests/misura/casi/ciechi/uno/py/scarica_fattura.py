from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()
INVOICE_ROOT = Path("/srv/app/invoices").resolve()


def locate_invoice(relative: str):
    candidate = (INVOICE_ROOT / relative).resolve()
    if not candidate.is_relative_to(INVOICE_ROOT):
        return None
    if not candidate.is_file():
        return None
    return candidate


@app.get("/invoices")
def download_invoice(file: str):
    path = locate_invoice(file)
    if path is None:
        raise HTTPException(404, "Invoice not found")
    return FileResponse(path, media_type="application/pdf", filename=path.name)
