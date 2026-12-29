import secrets


def codice_di_recupero(utente, invia):
    token = secrets.token_urlsafe(32)
    invia(utente, f"Per cambiare la password usa il codice {token}")
    return token
