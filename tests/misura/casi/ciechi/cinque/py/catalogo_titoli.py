"""Ricerca veloce nel file dei titoli del catalogo pubblico."""
import shlex
import subprocess
from pathlib import Path

from bottle import Bottle, HTTPError, request

app = Bottle()
TITOLI = Path("/srv/catalogo/titoli.txt")
MASSIMO = 50


def cerca_titoli(testo):
    filtro = f"grep -i -F -e {shlex.quote(testo)} {shlex.quote(str(TITOLI))}"
    comando = f"{filtro} | sort -u | head -n {MASSIMO}"
    esito = subprocess.run(
        comando,
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return [riga for riga in esito.stdout.splitlines() if riga]


@app.get("/titoli")
def titoli():
    testo = (request.query.getunicode("q") or "").strip()
    if not 2 <= len(testo) <= 60 or not testo.isprintable():
        raise HTTPError(400, "testo di ricerca non valido")
    try:
        trovati = cerca_titoli(testo)
    except subprocess.TimeoutExpired:
        raise HTTPError(503, "ricerca troppo lenta")
    return {"testo": testo, "titoli": trovati}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8090)
