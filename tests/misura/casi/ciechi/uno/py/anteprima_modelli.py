import re
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

app = FastAPI()
TEMPLATE_DIR = Path("email_templates")


def template_slug(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name):
        raise HTTPException(status_code=422, detail="invalid template name")
    return name


@app.get("/templates/preview", response_class=PlainTextResponse)
def preview(slug: str = Depends(template_slug)):
    target = TEMPLATE_DIR / f"{slug}.txt"
    if not target.exists():
        raise HTTPException(status_code=404)
    return target.read_text(encoding="utf-8")
