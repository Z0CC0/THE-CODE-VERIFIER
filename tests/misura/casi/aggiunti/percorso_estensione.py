from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/pagina")
def pagina():
    nome = request.args["nome"]
    if not nome.endswith((".txt", ".md")):
        abort(400)
    with open("pagine/" + nome, encoding="utf-8") as f:
        return {"testo": f.read()}
