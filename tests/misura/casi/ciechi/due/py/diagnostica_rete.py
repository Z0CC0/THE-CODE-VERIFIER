import ipaddress
import subprocess

from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(prefix="/diagnostica")


def indirizzo_ip(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        raise HTTPException(status_code=422, detail="indirizzo IP non valido")


@router.get("/ping")
def ping(host: str = Depends(indirizzo_ip)):
    esito = subprocess.run(
        ["ping", "-c", "3", host],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return {"raggiungibile": esito.returncode == 0, "uscita": esito.stdout}
