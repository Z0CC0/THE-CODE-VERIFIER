from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

app = FastAPI()

LANGUAGES = {"it", "en", "de", "fr"}


def back_to(page: str) -> str:
    if page.startswith("/"):
        return page
    return "/"


@app.get("/language/{code}")
def switch_language(code: str, page: str = "/"):
    if code not in LANGUAGES:
        raise HTTPException(status_code=404, detail="language not available")
    response = RedirectResponse(back_to(page), status_code=303)
    response.set_cookie(
        "language",
        code,
        max_age=31_536_000,
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response
