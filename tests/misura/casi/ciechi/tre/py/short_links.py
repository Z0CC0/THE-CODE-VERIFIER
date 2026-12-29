from collections import Counter

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

app = FastAPI()

LINKS = {
    "docs": "https://docs.example.com/start",
    "shop": "https://shop.example.com/",
    "help": "https://support.example.com/contact",
}
visits: Counter = Counter()


@app.get("/go/{slug}")
def follow(slug: str):
    target = LINKS.get(slug)
    if target is None:
        raise HTTPException(status_code=404, detail="link not found")
    visits[slug] += 1
    return RedirectResponse(target, status_code=302)


@app.get("/links")
def overview():
    return [{"slug": slug, "visits": visits[slug]} for slug in LINKS]
