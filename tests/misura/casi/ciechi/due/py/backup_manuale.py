import asyncio

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class RichiestaBackup(BaseModel):
    etichetta: str
    comprimi: bool = True


@router.post("/backup")
async def avvia_backup(dati: RichiestaBackup):
    opzione = "-czf" if dati.comprimi else "-cf"
    archivio = f"/backup/manuale-{dati.etichetta}.tar.gz"
    processo = await asyncio.create_subprocess_shell(
        f"tar {opzione} {archivio} /srv/dati",
        stderr=asyncio.subprocess.PIPE,
    )
    _, errori = await processo.communicate()
    if processo.returncode != 0:
        return {"ok": False, "dettaglio": errori.decode(errors="replace")}
    return {"ok": True, "archivio": archivio}
