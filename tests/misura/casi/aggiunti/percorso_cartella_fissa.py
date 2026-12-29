from flask import Flask, request, send_from_directory

app = Flask(__name__)


@app.get("/scarica")
def scarica():
    return send_from_directory("/srv/pubblici", request.args["nome"], as_attachment=True)
