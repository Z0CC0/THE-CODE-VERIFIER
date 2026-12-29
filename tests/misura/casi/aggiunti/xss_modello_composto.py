from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.get("/saluto")
def saluto():
    nome = request.args.get("nome", "ospite")
    return render_template_string("<p>Ciao " + nome + "</p>")
