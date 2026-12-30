"""Pagina del cruscotto vendite: i filtri scelti arrivano al codice della pagina."""
import json

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse

app = FastAPI(title="Cruscotto")

PAGINA = """<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>Cruscotto</title></head>
<body>
<h1 id="titolo"></h1>
<ul id="filtri"></ul>
<script>
const stato = __STATO__;
document.getElementById("titolo").textContent = stato.vista || "Vendite";
for (const [nome, valore] of Object.entries(stato.filtri)) {
  const voce = document.createElement("li");
  voce.textContent = nome + ": " + valore;
  document.getElementById("filtri").append(voce);
}
</script>
</body>
</html>"""

SOSTITUZIONI = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026"}


def per_script(valore) -> str:
    testo = json.dumps(valore)
    for carattere, codice in SOSTITUZIONI.items():
        testo = testo.replace(carattere, codice)
    return testo


@app.get("/cruscotto", response_class=HTMLResponse)
def cruscotto(
    vista: str = Query("", max_length=60),
    area: str = Query("", max_length=60),
    agente: str = Query("", max_length=60),
):
    stato = {"vista": vista, "filtri": {"area": area, "agente": agente}}
    return PAGINA.replace("__STATO__", per_script(stato))
