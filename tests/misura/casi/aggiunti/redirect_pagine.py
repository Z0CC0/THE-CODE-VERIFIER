from flask import Flask, redirect, request, url_for

app = Flask(__name__)
PAGINE = {"profilo", "ordini"}


@app.get("/profilo")
def profilo():
    return "profilo"


@app.get("/ordini")
def ordini():
    return "ordini"


@app.post("/entra")
def entra():
    poi = request.args.get("poi", "profilo")
    if poi not in PAGINE:
        poi = "profilo"
    return redirect(url_for(poi))
