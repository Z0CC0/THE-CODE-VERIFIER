import ast

from fastapi import APIRouter, Body, HTTPException

router = APIRouter()

KNOWN_KEYS = {"theme", "page_size", "columns"}


@router.post("/preferences/import")
def import_preferences(blob: str = Body(..., media_type="text/plain", max_length=4000)):
    try:
        data = ast.literal_eval(blob)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        raise HTTPException(status_code=400, detail="unreadable preferences")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="expected a mapping")
    return {key: data[key] for key in KNOWN_KEYS if key in data}
