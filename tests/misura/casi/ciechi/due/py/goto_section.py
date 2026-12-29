from fastapi import APIRouter
from fastapi.responses import RedirectResponse

router = APIRouter()

DESTINATIONS = {
    "billing": "/account/billing",
    "security": "/account/security",
    "docs": "https://docs.example.com/start",
}


@router.get("/go")
def go(to: str = "billing"):
    return RedirectResponse(DESTINATIONS.get(to, "/account"), status_code=302)
