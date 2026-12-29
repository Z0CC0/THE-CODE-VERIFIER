import sqlite3


def leggi(ordine):
    with sqlite3.connect("libri.db") as db:
        return db.execute(f"SELECT titolo, autore FROM libri ORDER BY {ordine}").fetchall()
