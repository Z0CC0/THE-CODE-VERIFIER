import os
from functools import lru_cache
from pathlib import Path

import pandas as pd
from flask import Flask, abort, jsonify, request

app = Flask(__name__)

ARCHIVIO = Path(os.environ.get("METEO_ARCHIVIO", "/srv/meteo"))
COLONNE = ["stazione", "ora", "temperatura", "umidita", "pioggia", "vento"]


@lru_cache(maxsize=8)
def carica_anno(anno: int) -> pd.DataFrame:
    return pd.read_csv(ARCHIVIO / f"letture-{anno}.csv", usecols=COLONNE)


def seleziona(tabella: pd.DataFrame, filtri: dict) -> pd.DataFrame:
    if filtri["stazione"]:
        tabella = tabella[tabella["stazione"] == filtri["stazione"]]
    if filtri["dove"]:
        tabella = tabella.query(filtri["dove"], engine="python")
    return tabella.head(filtri["limite"])


@app.get("/letture/<int:anno>")
def letture(anno: int):
    """Esempio: /letture/2024?stazione=NORD&dove=temperatura > 30 and vento < 5"""
    if not 1990 <= anno <= 2100:
        abort(404)
    filtri = {
        "stazione": request.args.get("stazione", ""),
        "dove": request.args.get("dove", "").strip(),
        "limite": min(request.args.get("limite", 100, type=int), 1000),
    }
    try:
        righe = seleziona(carica_anno(anno), filtri)
    except FileNotFoundError:
        abort(404)
    return jsonify(righe.to_dict(orient="records"))
