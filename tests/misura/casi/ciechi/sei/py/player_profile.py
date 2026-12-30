import os
import sqlite3
from contextlib import closing

from flask import Flask, abort
from markupsafe import Markup

app = Flask(__name__)

ROW = Markup('<li class="{kind}" title="{name}">{name} <small>{points} pts</small></li>')
CARD = Markup(
    "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{name}</title></head>"
    "<body><h1>{name}</h1><blockquote>{motto}</blockquote><ul>{trophies}</ul></body></html>"
)


def load(player_id):
    with closing(sqlite3.connect(os.environ.get("GAME_DB", "game.db"))) as conn:
        conn.row_factory = sqlite3.Row
        player = conn.execute(
            "SELECT name, motto FROM players WHERE id = ?", (player_id,)
        ).fetchone()
        trophies = conn.execute(
            "SELECT name, points FROM trophies WHERE player_id = ? ORDER BY points DESC",
            (player_id,),
        ).fetchall()
    return player, trophies


def trophy_list(trophies):
    return Markup("").join(
        ROW.format(kind="gold" if t["points"] >= 100 else "plain", name=t["name"], points=t["points"])
        for t in trophies
    )


@app.get("/players/<int:player_id>")
def profile(player_id):
    """Names, mottos and custom trophy names are typed by the players."""
    player, trophies = load(player_id)
    if player is None:
        abort(404)
    return CARD.format(
        name=player["name"],
        motto=player["motto"] or "",
        trophies=trophy_list(trophies),
    )
