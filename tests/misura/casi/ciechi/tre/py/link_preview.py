import re

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()
TITLE = re.compile(r"<title[^>]*>([^<]*)</title>", re.IGNORECASE)


class LinkRequest(BaseModel):
    url: str


async def fetch_page(url: str) -> str:
    async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
        response = await client.get(url)
        response.raise_for_status()
        return response.text


def extract_preview(page: str) -> dict:
    match = TITLE.search(page)
    return {
        "title": match.group(1).strip() if match else None,
        "excerpt": page[:500],
    }


@app.post("/preview")
async def preview(link: LinkRequest):
    try:
        page = await fetch_page(link.url)
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="page not reachable")
    return {"url": link.url, **extract_preview(page)}
