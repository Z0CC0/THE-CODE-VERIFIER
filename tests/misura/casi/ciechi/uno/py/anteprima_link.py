from urllib.parse import quote, urlsplit

import httpx
from fastapi import FastAPI, HTTPException

app = FastAPI()

ALLOWED_HOSTS = {"blog.example.com", "news.example.com"}


def normalise(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return f"https://{parts.hostname}{quote(parts.path or '/')}"


@app.get("/preview")
async def preview(url: str):
    try:
        safe_url = normalise(url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    async with httpx.AsyncClient(follow_redirects=False, timeout=5) as client:
        response = await client.get(safe_url)
    return {"status": response.status_code, "snippet": response.text[:500]}
