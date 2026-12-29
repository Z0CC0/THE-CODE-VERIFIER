from flask import Flask, render_template_string, request

app = Flask(__name__)
PAGINA = "<!doctype html><p>Ciao {{ nome }}</p>"


@app.get("/saluto")
def saluto():
    return render_template_string(PAGINA, nome=request.args.get("nome", "ospite"))
