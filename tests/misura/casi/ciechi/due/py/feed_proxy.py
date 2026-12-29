import httpx
from fastapi import APIRouter, HTTPException, Response

router = APIRouter()

FEEDS = {
    "company": "https://news.example.com/company.xml",
    "product": "https://news.example.com/product.xml",
    "status": "https://status.example.com/history.rss",
}


@router.get("/feeds")
async def proxy_feed(source: str = "company"):
    url = FEEDS.get(source)
    if url is None:
        raise HTTPException(status_code=404, detail="unknown feed")
    async with httpx.AsyncClient(timeout=8) as client:
        upstream = await client.get(url)
    return Response(content=upstream.content, media_type="application/rss+xml")
