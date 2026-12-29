from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException

router = APIRouter()


def partner_url(callback: str) -> str:
    parsed = urlsplit(callback)
    host = parsed.hostname or ""
    if parsed.scheme != "https" or not host.endswith("example.com"):
        raise HTTPException(status_code=400, detail="not a partner URL")
    return callback


@router.get("/partners/status")
async def partner_status(url: str = Depends(partner_url)):
    async with httpx.AsyncClient(follow_redirects=False, timeout=4) as client:
        response = await client.get(url)
    return {"code": response.status_code, "preview": response.text[:300]}
