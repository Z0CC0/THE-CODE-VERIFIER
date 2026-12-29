import logging

COLONNE = frozenset({"titolo", "autore", "anno"})


def colonna(valore):
    if valore not in COLONNE:
        logging.warning("colonna sconosciuta: %s", valore)
    return valore
