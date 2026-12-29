from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/benvenuto")
def benvenuto():
    nome = escape(request.args.get("nome", "ospite"))
    return f"""<!doctype html>
<html lang="it">
  <head><meta charset="utf-8"><title>Benvenuto</title></head>
  <body>
    <h1>Ciao {nome}!</h1>
    <p>Siamo felici di rivederti.</p>
  </body>
</html>"""
