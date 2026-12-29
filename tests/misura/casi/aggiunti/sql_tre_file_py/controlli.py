from flask import abort

COLONNE = frozenset({"titolo", "autore", "anno"})


def colonna(valore):
    if valore not in COLONNE:
        abort(400, "colonna sconosciuta")
    return valore
