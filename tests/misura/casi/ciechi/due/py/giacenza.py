import re

import httpx
from fastapi import APIRouter
from pydantic import BaseModel, field_validator

router = APIRouter()

FORMATO_SKU = re.compile(r"[A-Z]{3}-[0-9]{5}")


class Interrogazione(BaseModel):
    sku: str

    @field_validator("sku")
    @classmethod
    def controlla_sku(cls, valore: str) -> str:
        if not FORMATO_SKU.fullmatch(valore):
            raise ValueError("sku non valido")
        return valore


@router.post("/giacenza")
async def giacenza(corpo: Interrogazione):
    async with httpx.AsyncClient(base_url="https://magazzino.example.com") as client:
        risposta = await client.get(f"/api/v2/articoli/{corpo.sku}/giacenza", timeout=5)
    risposta.raise_for_status()
    return risposta.json()
