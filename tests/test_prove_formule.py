"""Le prove (tcv.prove) su formule controllate nodo per nodo, firme calcolate su un pezzo del dato, ricerche in un elenco
con next(), espressioni regolari con un dato protetto. Ogni gruppo ha i controlli che somigliano a quello buono e non
bastano: su quelli un risultato non deve scendere."""

import textwrap

import pytest

from tcv.prove.python import ProvePython


def motivo(tipo: str, codice: str):
    testo = textwrap.dedent(codice)
    riga = next(i for i, r in enumerate(testo.splitlines(), 1) if "# QUI" in r)
    trovato = ProvePython({"app.py": testo}).motivo("app.py", tipo, (riga, None, riga, None))
    return None if trovato is None else str(trovato)


FORMULA = """
    import ast
    from flask import Flask, abort, request
    app = Flask(__name__)
    AMMESSI = ({ammessi})

    @app.get("/conto")
    def conto():
        formula = request.args["formula"]
        albero = ast.parse(formula, mode="eval")
        {controllo}
        return str({esegue})  # QUI
    """
CONTI = "ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Name, ast.Load, ast.operator, ast.unaryop"
GIRO = """for nodo in ast.walk(albero):
            if not isinstance(nodo, AMMESSI):
                abort(400)"""
ESEGUE = "eval(compile(albero, 'f', 'eval'), {'__builtins__': {}}, {'x': 2})"


@pytest.mark.parametrize("ammessi,controllo,esegue", [
    (CONTI, GIRO, ESEGUE),
    (CONTI, GIRO, "eval(formula, {'x': 2})"),
    (CONTI, """for nodo in ast.walk(albero):
            if type(nodo) not in AMMESSI:
                raise ValueError("no")""", ESEGUE),
    (CONTI, """if not all(isinstance(n, AMMESSI) for n in ast.walk(albero)):
            abort(400)""", ESEGUE),
    (CONTI, """if any(not isinstance(n, AMMESSI) for n in ast.walk(albero)):
            abort(400)""", ESEGUE),
    (CONTI, """for nodo in ast.walk(albero):
            if isinstance(nodo, AMMESSI):
                continue
            abort(400)""", ESEGUE),
])
def test_formula_con_soli_conti(ammessi, controllo, esegue):
    trovato = motivo("code", FORMULA.format(ammessi=ammessi, controllo=controllo, esegue=esegue))
    assert trovato is not None and "pezzo per pezzo" in trovato


@pytest.mark.parametrize("ammessi,controllo,esegue", [
    (CONTI + ", ast.Call", GIRO, ESEGUE),                      # si chiama una funzione
    (CONTI + ", ast.Attribute", GIRO, ESEGUE),
    ("ast.expr, ast.Expression", GIRO, ESEGUE),                # ast.expr le comprende tutte
    ("ast.AST,", GIRO, ESEGUE),
    ("ast.Call, ast.Attribute", GIRO.replace("not ", ""), ESEGUE),   # dice solo cosa e' vietato
    (CONTI, GIRO.replace("abort(400)", "print(nodo)"), ESEGUE),      # se ne accorge e va avanti
    (CONTI, GIRO.replace("abort(400)", "break"), ESEGUE),
    (CONTI, """for nodo in ast.walk(albero):
            if isinstance(nodo, ast.Call):
                continue
            if not isinstance(nodo, AMMESSI):
                abort(400)""", ESEGUE),
    (CONTI, """for nodo in ast.walk(albero):
            if not isinstance(nodo, AMMESSI):
                abort(400)
            break""", ESEGUE),
    (CONTI, GIRO.replace("ast.walk", "ast.iter_child_nodes"), ESEGUE),    # guarda solo il primo piano
    (CONTI, GIRO, "eval(request.args['altra'])"),
    (CONTI, GIRO, "eval('x.' + formula)"),                     # la formula controllata finisce dentro un'altra
    (CONTI, GIRO + "\n        albero = ast.parse(request.args['altra'], mode='eval')", ESEGUE),
    (CONTI, "if not any(isinstance(n, AMMESSI) for n in ast.walk(albero)):\n            abort(400)", ESEGUE),
])
def test_formula_controllata_male(ammessi, controllo, esegue):
    assert motivo("code", FORMULA.format(ammessi=ammessi, controllo=controllo, esegue=esegue)) is None


FORMULE = """
    from flask import Flask, abort, request
    app = Flask(__name__)
    FORMULE = {{"margine": ("ricavi, costi", "ricavi - costi"), "quota": ("a, b", "a / b")}}

    class Indicatore:
        {classe}
        def __init__(self, nome, testo):
            try:
                {assegna}
            except KeyError:
                abort(404)
            self.nome = nome

        def valuta(self, valori):
            return eval(self.formula, {{"__builtins__": {{}}}}, valori)  # QUI

    {dopo}

    @app.get("/x/<nome>")
    def x(nome):
        return str(Indicatore(nome, request.args.get("testo")).valuta({{"a": 1}}))
    """


@pytest.mark.parametrize("classe,assegna,dopo,sicuro", [
    ("tipo = 1", "campi, self.formula = FORMULE[nome]", "", True),
    ("tipo = 1", "campi, self.formula = FORMULE[nome][0], FORMULE[nome][1]", "", True),
    ("tipo = 1", "campi, self.formula = nome, testo", "", False),
    ("formula = open('f').read()", "campi, self.formula = FORMULE[nome]", "", False),   # su una strada resta quella di classe
    ("tipo = 1", "campi, self.formula = FORMULE[nome]", "def cambia(i):\n        i.formula = request.args['f']", False),
    ("tipo = 1", "campi, self.formula = FORMULE[nome]", "def cambia(i):\n        setattr(i, 'formula', request.args['f'])", False),
])
def test_formula_presa_da_un_elenco_nel_costruttore(classe, assegna, dopo, sicuro):
    trovato = motivo("code", FORMULE.format(classe=classe, assegna=assegna, dopo=dopo))
    assert (trovato is not None) is sicuro


FIRMA = """
    import base64, hashlib, hmac, os, pickle
    from flask import Flask, abort, request
    app = Flask(__name__)
    CHIAVE = {chiave}

    def firma(contenuto):
        return hmac.new(CHIAVE, contenuto, hashlib.sha256).digest()

    @app.get("/x")
    def x():
        grezzo = base64.b64decode(request.args["c"])
        ricevuta, contenuto = {pezzi}
        {controllo}
        return str(pickle.loads({legge}))  # QUI
    """
SEGRETA = 'os.environ["CHIAVE"].encode()'
CONFRONTA = "if not hmac.compare_digest(ricevuta, firma(contenuto)):\n            abort(400)"


@pytest.mark.parametrize("chiave,pezzi,controllo,legge,sicuro", [
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA, "contenuto", True),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA, "grezzo[32:]", True),
    (SEGRETA, "grezzo[-32:], grezzo[:-32]", CONFRONTA, "grezzo[:-32]", True),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA, "grezzo", False),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA, "grezzo[:32]", False),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA, "grezzo[31:]", False),
    (SEGRETA, "grezzo[-32:], grezzo[:-32]", CONFRONTA, "grezzo[:32]", False),   # il segno meno conta
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA.replace("abort(400)", "print('?')"), "contenuto", False),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA.replace("not ", ""), "contenuto", False),
    (SEGRETA, "grezzo[:32], grezzo[32:]", CONFRONTA.replace("firma(contenuto)", "firma(ricevuta)"), "contenuto", False),
    ('b"parola"', "grezzo[:32], grezzo[32:]", CONFRONTA, "contenuto", False),   # la chiave la legge chiunque
    ('request.args["k"].encode()', "grezzo[:32], grezzo[32:]", CONFRONTA, "contenuto", False),
])
def test_firma_su_un_pezzo_del_dato(chiave, pezzi, controllo, legge, sicuro):
    trovato = motivo("code", FIRMA.format(chiave=chiave, pezzi=pezzi, controllo=controllo, legge=legge))
    assert (trovato is not None and "firma" in trovato) is sicuro


def test_scrivere_un_oggetto_non_e_rileggerlo():
    assert "viene scritto" in (motivo("code", "import pickle\ndef salva(x):\n    return pickle.dumps(x)  # QUI\n") or "")
    assert motivo("code", "import pickle\ndef copia(x, y):\n    return pickle.dumps(pickle.loads(y))  # QUI\n") is None


CERCA = """
    from urllib.parse import urlsplit
    import requests
    from flask import Flask, abort, request
    app = Flask(__name__)
    SITI = ("a.example.com", "b.example.com")

    @app.get("/x")
    def x():
        parti = urlsplit(request.args.get("url", ""))
        sito = {cerca}
        {controllo}
        return requests.get({indirizzo}).text  # QUI
    """
TROVA = "next((s for s in SITI if s == parti.hostname), None)"
MANCA = "if sito is None:\n            abort(400)"


@pytest.mark.parametrize("cerca,controllo,indirizzo,sicuro", [
    (TROVA, MANCA, "f'https://{sito}{parti.path}'", True),
    (TROVA, "if not sito:\n            abort(400)", "f'https://{sito}{parti.path}'", True),
    (TROVA, MANCA, "parti.geturl()", False),
    (TROVA, "pass", "f'https://{parti.hostname}/'", False),                 # nessuno guarda se l'ha trovato
    (TROVA, "if sito is not None:\n            abort(400)", "f'https://{parti.hostname}/'", False),
    (TROVA.replace("==", "!="), MANCA, "f'https://{sito}{parti.path}'", False),    # il percorso e' di un altro sito
    (TROVA.replace("s == parti.hostname", "s in parti.path"), MANCA, "f'https://{sito}{parti.path}'", False),
    (TROVA.replace("SITI", "request.args.getlist('s')"), MANCA, "f'https://{sito}{parti.path}'", False),
    (TROVA, MANCA, "f'https://{sito}{parti.query}'", False),                # ?@altro.sito: la query non comincia con una barra
])
def test_sito_cercato_in_un_elenco(cerca, controllo, indirizzo, sicuro):
    assert (motivo("url", CERCA.format(cerca=cerca, controllo=controllo, indirizzo=indirizzo)) is not None) is sicuro


@pytest.mark.parametrize("modello,sicuro", [
    ("'^' + re.escape(q)", True),
    ("rf'\\b{re.escape(q)}\\b'", True),
    ("rf'(?:{re.escape(q)})+$'", False),       # un gruppo ripetuto attorno al dato
    ("'^' + q", False),
    ("re.escape(q) + q", False),
    ("'(a+)+$'", False),                       # scritta tutta nel codice: puo' essere lenta di suo
    ("html.escape(q)", False),
])
def test_espressione_regolare_con_un_dato_protetto(modello, sicuro):
    trovato = motivo("regex", f"""
        import html, re
        from flask import request
        def cerca(testi):
            q = request.args["q"]
            return [t for t in testi if re.search({modello}, t)]  # QUI
        """)
    assert (trovato is not None and "re.escape" in trovato) is sicuro


@pytest.mark.parametrize("nel_giro,sicuro", [
    ("tot += riga", True),
    ("nome = riga", False),
    ("nome += riga", False),
    ("nomi.append(riga)", True),
])
def test_cio_che_un_ciclo_non_cambia_resta_riconoscibile(nel_giro, sicuro):
    """Un controllo dopo il ciclo vale per la variabile che c'era prima, se il ciclo non la tocca."""
    trovato = motivo("path", f"""
        from flask import abort, request
        def apri(righe):
            nome, tot, nomi = request.args["n"], "", []
            copia = nome
            for riga in righe:
                {nel_giro}
            if nome not in ("a.txt", "b.txt"):
                abort(404)
            return open("/srv/" + copia).read()  # QUI
        """)
    assert (trovato is not None) is sicuro
