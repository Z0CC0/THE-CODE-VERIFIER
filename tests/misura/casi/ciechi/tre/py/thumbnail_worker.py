import subprocess
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI()
ORIGINALS = Path("/srv/images/originals")
THUMBNAILS = Path("/srv/images/thumbnails")


class ThumbnailRequest(BaseModel):
    image_id: UUID
    width: int = Field(ge=16, le=2000)
    height: int = Field(ge=16, le=2000)
    output: Literal["png", "jpg", "webp"] = "png"


@app.post("/thumbnails", status_code=201)
def create_thumbnail(body: ThumbnailRequest):
    source = ORIGINALS / f"{body.image_id}.jpg"
    if not source.is_file():
        raise HTTPException(status_code=404, detail="image not found")
    size = f"{body.width}x{body.height}"
    target = THUMBNAILS / f"{body.image_id}-{size}.{body.output}"
    subprocess.run(
        ["convert", str(source), "-resize", size, str(target)],
        check=True,
        timeout=60,
    )
    return {"thumbnail": target.name}
