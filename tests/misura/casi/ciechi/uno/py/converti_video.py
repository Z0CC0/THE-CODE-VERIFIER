import re
import subprocess

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()


class ConvertJob(BaseModel):
    filename: str
    width: int = 640


@app.post("/convert")
def convert(job: ConvertJob):
    if not re.match(r"[\w-]+\.(mp4|mov|avi)", job.filename):
        raise HTTPException(400, "unsupported file name")

    cmd = f"ffmpeg -y -i uploads/{job.filename} -vf scale={job.width}:-2 out/converted.mp4"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        raise HTTPException(500, "conversion failed")
    return {"status": "ok"}
