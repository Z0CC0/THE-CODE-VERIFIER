"""Ricerca di una targa nel registro dei varchi, che sta su un'altra macchina."""
import shlex
import subprocess

from bottle import Bottle, HTTPError, request

app = Bottle()

SERVER = "lettura@varchi.example.com"
REGISTRI = {
    "oggi": "/var/log/varchi/accessi.log",
    "ieri": "/var/log/varchi/accessi.log.1",
}


def cerca_nel_registro(testo, registro):
    remoto = " ".join(["grep", "-F", "-m", "200", "--", shlex.quote(testo), registro])
    esito = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", SERVER, remoto],
        capture_output=True,
        text=True,
        timeout=20,
    )
    # grep esce con 1 quando non trova niente
    if esito.returncode not in (0, 1):
        raise RuntimeError("registro non raggiungibile")
    return esito.stdout.splitlines()


@app.get("/varchi/transiti")
def transiti():
    targa = request.query.getunicode("targa", "").strip().upper()
    registro = REGISTRI.get(request.query.giorno or "oggi")
    if registro is None:
        raise HTTPError(400, "Giorno non valido")
    if not 4 <= len(targa) <= 20 or not targa.isprintable():
        raise HTTPError(400, "Targa non valida")
    try:
        righe = cerca_nel_registro(targa, registro)
    except (RuntimeError, subprocess.TimeoutExpired):
        raise HTTPError(502, "Registro non raggiungibile")
    return {"transiti": righe}
