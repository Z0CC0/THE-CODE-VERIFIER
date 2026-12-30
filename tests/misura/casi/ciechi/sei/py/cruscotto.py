"""Cruscotto delle celle climatiche del laboratorio."""
import asyncio
import json

import tornado.web

PAGINA = """<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>Celle climatiche</title></head>
<body>
<h1 id="titolo"></h1>
<table id="celle"></table>
<script id="dati" type="application/json">@@DATI@@</script>
<script>
  const dati = JSON.parse(document.getElementById("dati").textContent);
  document.getElementById("titolo").textContent = dati.titolo;
  for (const cella of dati.celle) {
    const riga = document.getElementById("celle").insertRow();
    riga.insertCell().textContent = cella.nome;
    riga.insertCell().textContent = cella.gradi;
  }
</script>
</body>
</html>"""

CELLE = [
    {"nome": "Cella 1", "gradi": 4.0},
    {"nome": "Cella 2", "gradi": -20.5},
    {"nome": "Incubatore", "gradi": 37.1},
]


def per_script(valore):
    testo = json.dumps(valore)
    for carattere in "<>&":
        testo = testo.replace(carattere, f"\\u{ord(carattere):04x}")
    return testo


class CruscottoHandler(tornado.web.RequestHandler):
    def get(self):
        filtro = self.get_query_argument("cella", "")
        dati = {
            "titolo": self.get_query_argument("titolo", "Celle climatiche"),
            "celle": [c for c in CELLE if filtro.lower() in c["nome"].lower()],
        }
        self.write(PAGINA.replace("@@DATI@@", per_script(dati)))


async def main():
    app = tornado.web.Application([(r"/cruscotto", CruscottoHandler)])
    app.listen(8892, address="127.0.0.1")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
