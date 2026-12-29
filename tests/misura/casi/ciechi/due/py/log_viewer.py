from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

router = APIRouter(prefix="/ops")

LOG_DIR = "/var/log/shop/"


def sanitize(name: str) -> str:
    return name.replace("../", "").lstrip("/")


@router.get("/logs/{name:path}", response_class=PlainTextResponse)
def read_log(name: str, lines: int = 200):
    safe_name = sanitize(name)
    try:
        with open(LOG_DIR + safe_name, encoding="utf-8", errors="replace") as fh:
            content = fh.readlines()
    except OSError:
        raise HTTPException(status_code=404, detail="log not found")
    return "".join(content[-lines:])
