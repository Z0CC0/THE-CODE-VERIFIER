from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

app = FastAPI()

DESTINATIONS = {
    "docs": "https://docs.example.com/start",
    "status": "https://status.example.com",
    "shop": "/shop",
}


@app.get("/go")
def go(to: str):
    target = DESTINATIONS.get(to)
    if target is None:
        raise HTTPException(status_code=404, detail="unknown destination")
    return RedirectResponse(target, status_code=302)
