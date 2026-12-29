import random
import string


def codice_di_recupero(utente, invia):
    token = "".join(random.choice(string.ascii_letters) for _ in range(20))
    invia(utente, f"Per cambiare la password usa il codice {token}")
    return token
