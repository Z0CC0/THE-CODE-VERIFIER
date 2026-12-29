import requests


def saldo(conto):
    risposta = requests.get(f"https://banca.example.com/conti/{int(conto)}", verify=False, timeout=10)
    return risposta.json()["saldo"]
