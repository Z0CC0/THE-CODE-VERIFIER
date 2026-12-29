import yaml
from fastapi import FastAPI, File, HTTPException, UploadFile

app = FastAPI()

REQUIRED = {"name", "version"}


@app.post("/config/import")
async def import_config(file: UploadFile = File(...)):
    raw = await file.read()
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        raise HTTPException(400, "invalid YAML")
    if not isinstance(data, dict) or not REQUIRED <= data.keys():
        raise HTTPException(422, "missing required keys")
    return {"name": data["name"], "version": data["version"]}
