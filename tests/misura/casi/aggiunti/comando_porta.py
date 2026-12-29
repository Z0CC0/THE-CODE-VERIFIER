import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.get("/prova")
def prova():
    porta = int(request.args.get("porta", 80))
    computer = request.args["computer"]
    esito = subprocess.run(f"nc -zv {computer} {porta}", shell=True)
    return {"aperta": esito.returncode == 0}
