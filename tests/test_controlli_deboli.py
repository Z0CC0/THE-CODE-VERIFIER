"""Il controllo che c'e' ma non basta, visto da flow (Python): si segnala e si dice perche'; quello giusto, scritto nello
stesso posto, non si segnala. Ogni coppia cambia solo il controllo."""

import pytest

from tcv.tools import flow

TESTA = """
import base64, hmac, html, io, json, os, pickle, re, shlex, sqlite3, subprocess, zipfile
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlparse
import requests, httpx
from flask import Flask, abort, redirect, request, send_file
from markupsafe import escape
app = Flask(__name__)
BASE = "/srv/dati"
CARTELLA = Path("/srv/dati")
SITI = {"sito.it", "www.sito.it"}
CAMPI = {"nome": "nome", "data": "creato_il"}

@app.route("/x")
def x():
    v = request.args.get("v", "")
"""


def _flow(corpo: str, testa: str = TESTA) -> list:
    righe = "".join(f"    {r}\n" if r else "\n" for r in corpo.strip("\n").split("\n"))
    trovati, an = flow.analyze({"app.py": testa + righe})
    assert not an.unreadable, corpo
    return trovati


def _tipi(trovati) -> list[str]:
    return sorted({f.rule_id.removeprefix("external-to-") for f in trovati})


# nome -> (controllo debole, controllo giusto, il resto della funzione, tipo, un pezzo del perche')
COPPIE = {
    "prefisso senza separatore": (
        "p = os.path.realpath(os.path.join(BASE, v))\nif not p.startswith(BASE):\n    abort(404)",
        "p = os.path.realpath(os.path.join(BASE, v))\nif not p.startswith(BASE + os.sep):\n    abort(404)",
        "return open(p).read()", "path", "la cartella accanto passa"),
    "percorso non risolto": (
        "p = os.path.join(BASE, v)\nif not p.startswith(BASE + '/'):\n    abort(404)",
        "p = os.path.normpath(os.path.join(BASE, v))\nif not p.startswith(BASE + '/'):\n    abort(404)",
        "return open(p).read()", "path", "prima di togliere i"),
    "is_relative_to senza resolve": (
        "p = CARTELLA / v\nif not p.is_relative_to(CARTELLA):\n    abort(404)",
        "p = (CARTELLA / v).resolve()\nif not p.is_relative_to(CARTELLA):\n    abort(404)",
        "return send_file(p)", "path", "prima di togliere i"),
    "relative_to senza resolve": (
        "p = CARTELLA / v\np.relative_to(CARTELLA)",
        "p = (CARTELLA / v).resolve()\np.relative_to(CARTELLA)",
        "return p.read_text()", "path", "prima di togliere i"),
    "commonprefix": (
        "p = os.path.realpath(os.path.join(BASE, v))\nif os.path.commonprefix([BASE, p]) != BASE:\n    abort(404)",
        "p = os.path.realpath(os.path.join(BASE, v))\nif os.path.commonpath([BASE, p]) != BASE:\n    abort(404)",
        "return open(p).read()", "path", "confronta le lettere"),
    "tolti i punti": (
        "p = v.replace('../', '')", "p = os.path.basename(v)",
        "return open(os.path.join(BASE, p)).read()", "path", "toglie «../» una volta sola"),
    "nome con le cartelle in un'espressione": (
        "if not re.fullmatch(r'(?:a\\.json|[\\w./-]+\\.json)', v) or '..' in v:\n    abort(404)",
        "if not re.fullmatch(r'(?:a\\.json|dati/\\w[\\w.-]*\\.json)', v) or '..' in v:\n    abort(404)",
        "return open(os.path.join(BASE, v)).read()", "path", "comincia con /"),
    "cartella scritta nel codice, il resto no": (
        "if not v.startswith('temi/') or v[1:].startswith('/'):\n    abort(404)",
        "if not v.startswith('temi/') or '..' in v[len('temi/'):]:\n    abort(404)",
        "return open(os.path.join(BASE, v)).read()", "path", ""),
    "il resto controllato, piu' in la' dell'inizio": (
        "if not v.startswith('temi/') or '..' in v[8:]:\n    abort(404)", "if not v.startswith('temi/') or '..' in v[5:]:\n    abort(404)",
        "return open(os.path.join(BASE, v)).read()", "path", ""),
    "solo l'estensione": (
        "p = v\nif not p.endswith('.pdf'):\n    abort(404)",
        "p = v\nif not p.endswith('.pdf') or '/' in p or '\\\\' in p:\n    abort(404)",
        "return open(os.path.join(BASE, p)).read()", "path", "come finisce il nome"),
    "cartella madre": (
        "p = (CARTELLA / v).resolve()\nif str(p.parent) in ('', '.'):\n    abort(404)",
        "p = (CARTELLA / v).resolve()\nif p.parent != CARTELLA:\n    abort(404)",
        "return send_file(p)", "path", ""),
    "decodificato dopo": (
        "if '/' in v or '..' in v:\n    abort(404)\np = unquote(v)",
        "p = unquote(v)\nif '/' in p or '..' in p:\n    abort(404)",
        "return open(os.path.join(BASE, p)).read()", "path", "ancora codificato"),
    "fine del sito senza punto": (
        "host = urlsplit(v).hostname or ''\nif not host.endswith('sito.it'):\n    abort(400)",
        "host = urlsplit(v).hostname or ''\nif host != 'sito.it' and not host.endswith('.sito.it'):\n    abort(400)",
        "return requests.get(v, timeout=5).text", "url", "punto davanti"),
    "nome del sito cercato dentro": (
        "if 'sito.it' not in v:\n    abort(400)",
        "if urlparse(v).hostname not in SITI:\n    abort(400)",
        "return requests.get(v, timeout=5).text", "url", "in un punto qualsiasi"),
    "inizio dell'indirizzo": (
        "if not v.startswith('https://sito.it'):\n    abort(400)",
        "if not v.startswith('https://sito.it/'):\n    abort(400)",
        "return redirect(v)", "redirect", "solo l'inizio dell'indirizzo"),
    "solo il protocollo": (
        "if urlsplit(v).scheme not in ('http', 'https'):\n    abort(400)\nif not v.startswith('https://'):\n    abort(400)",
        "if urlsplit(v).scheme not in ('http', 'https') or urlsplit(v).netloc not in SITI:\n    abort(400)",
        "return redirect(v)", "redirect", "non a quale sito porta"),
    "una barra sola": (
        "if not v.startswith('/'):\n    v = '/'",
        "if not v.startswith('/') or v.startswith('//') or v.startswith('/\\\\'):\n    v = '/'",
        "return redirect(v)", "redirect", "//altro.com"),
    "siti vietati": (
        "if urlsplit(v).hostname in ('localhost', '127.0.0.1'):\n    abort(400)",
        "if urlsplit(v).hostname not in ('sito.it', 'cdn.sito.it'):\n    abort(400)",
        "return requests.get(v, timeout=5).text", "url", "in altri modi"),
    "espressione senza la fine": (
        "if not re.match(r'[a-z0-9_]+', v):\n    abort(400)", "if not re.fullmatch(r'[a-z0-9_]+', v):\n    abort(400)",
        "return subprocess.run('mostra ' + v, shell=True).stdout", "shell", "non copre tutto il testo"),
    "espressione su piu' righe": (
        "if not re.search(r'^\\w+$', v, re.MULTILINE):\n    abort(400)", "if not re.search(r'^\\w+$', v):\n    abort(400)",
        "return subprocess.run('mostra ' + v, shell=True).stdout", "shell", "una riga giusta"),
    "espressione larga": (
        "if not re.fullmatch(r'[^\\n]{1,40}', v):\n    abort(400)", "if not re.fullmatch(r'[\\w.-]{1,40}', v):\n    abort(400)",
        "return subprocess.run('mostra ' + v, shell=True).stdout", "shell", "lascia passare"),
    "punto libero": (
        "if not re.match(r'https://sito.it/', v):\n    abort(400)", "if not re.match(r'https://sito\\.it/', v):\n    abort(400)",
        "return requests.get(v, timeout=5).text", "url", "qualunque carattere"),
    "elenco di testi vietati": (
        "if any(p in v for p in (';', '|', '&&')):\n    abort(400)", "if v not in CAMPI:\n    abort(400)",
        "return subprocess.run('mostra ' + v, shell=True).stdout", "shell", "lascia passare tutti gli altri"),
    "controllo dopo l'uso": (
        "dati = open(os.path.join(BASE, v)).read()\nif '/' in v:\n    abort(404)",
        "if '/' in v:\n    abort(404)\ndati = open(os.path.join(BASE, v)).read()",
        "return dati", "path", "arriva dopo"),
    "controllo in un ramo solo": (
        "if request.args.get('interno'):\n    if '/' in v:\n        abort(404)", "if '/' in v:\n    abort(404)",
        "return open(os.path.join(BASE, v)).read()", "path", ""),
    "protezione dell'HTML in un comando": (
        "p = html.escape(v)", "p = shlex.quote(v)",
        "return subprocess.run('mostra ' + p, shell=True).stdout", "shell", "protegge una pagina HTML"),
    "virgolette attorno a quote": (
        "p = '\"' + shlex.quote(v) + '\"'", "p = shlex.quote(v)",
        "return subprocess.run('mostra ' + p, shell=True).stdout", "shell", "fra altre virgolette"),
    "HTML dentro uno script": (
        "p = '<script>var a = \"' + html.escape(v) + '\"</script>'", "p = '<p>' + html.escape(v) + '</p>'",
        "return p", "html", "dentro uno script"),
    "HTML in un collegamento": (
        "p = f'<a href=\"{escape(v)}\">vai</a>'", "p = f'<a href=\"/cerca?q={escape(v)}\">vai</a>'",
        "return p", "html", "javascript:"),
    "HTML in onclick": (
        "p = f'<b onclick=\"apri(1, {escape(v)})\">vai</b>'", "p = f'<b data-v=\"{escape(v)}\">vai</b>'",
        "return p", "html", "onclick"),
    "JSON in uno script": (
        "p = '<script>var a = ' + json.dumps(v) + '</script>'",
        "p = '<script>var a = ' + json.dumps(v).replace('<', '\\\\u003c') + '</script>'",
        "return p", "html", "</script>"),
    "virgolette raddoppiate senza virgolette": (
        "q = \"SELECT * FROM t WHERE id = \" + v.replace(\"'\", \"''\")", "q = \"SELECT * FROM t WHERE id = '\" + v.replace(\"'\", \"''\") + \"'\"",
        "return str(sqlite3.connect('d').execute(q).fetchall())", "sql", "non sta fra virgolette"),
    "eval senza builtins": (
        "r = eval(v, {'__builtins__': {}})", "r = eval(str(float(v)), {'__builtins__': {}})",
        "return str(r)", "code", "__builtins__"),
    "espressione cercata, lunghezza": (
        "if len(v) > 40:\n    abort(400)\np = v", "p = re.escape(v)",
        "return str(re.search(p, 'testo') is not None)", "regex", "sei caratteri"),
}


@pytest.mark.parametrize("nome", COPPIE)
def test_debole_si_segnala_e_dice_perche(nome):
    debole, _, resto, tipo, perche = COPPIE[nome]
    trovati = [f for f in _flow(f"{debole}\n{resto}") if f.rule_id == f"external-to-{tipo}"]
    assert trovati, nome
    assert perche in str(trovati[0].message), str(trovati[0].message)


@pytest.mark.parametrize("nome", COPPIE)
def test_giusto_non_si_segnala(nome):
    _, giusto, resto, tipo, _ = COPPIE[nome]
    assert tipo not in _tipi(_flow(f"{giusto}\n{resto}")), nome


# ------------------------------------------------------------------ funzioni che controllano, scritte nel progetto
CONTROLLA = TESTA.replace("@app.route", """def sicuro(p):
    {corpo}

@app.route""")


@pytest.mark.parametrize(("corpo", "uso", "trova"), [
    ("return p.startswith('/srv')", "if not sicuro(v):\n    abort(404)", True),               # non basta
    ("return '/' not in p", "if not sicuro(v):\n    abort(404)", False),
    ("return '/' not in p", "sicuro(v)", True),                                                # nessuno guarda la risposta
    ("if '/' in p:\n        abort(404)", "sicuro(v)", False),                                    # si ferma da sola
])
def test_funzione_di_controllo_letta_non_creduta(corpo, uso, trova):
    trovati = _flow(f"{uso}\nreturn open(os.path.join(BASE, v)).read()", CONTROLLA.replace("{corpo}", corpo))
    assert ("path" in _tipi(trovati)) == trova
    if trova and uso == "sicuro(v)":
        assert "nessuno guarda la risposta" in str(trovati[0].message)


# ------------------------------------------------------------------ cio' che somiglia e non e' un pericolo
@pytest.mark.parametrize("corpo", [
    # un file in memoria non e' un percorso
    "dati = requests.get('https://sito.it/a.zip', timeout=5).content\nwith zipfile.ZipFile(io.BytesIO(dati)) as z:\n    return str(z.namelist())",
    # rename di una tabella, non di un file
    "tabella = requests.get('https://sito.it/a', timeout=5).json()\nreturn str(tabella.rename({'a': 'b'}))",
    # la chiave di un dizionario scritto nel codice
    "colonna = CAMPI.get(v)\nif colonna is None:\n    abort(400)\nreturn open(os.path.join(BASE, v)).read()",
    # segni scritti con chr()
    "if any(c in v for c in ('/', chr(92), ':')):\n    abort(400)\nreturn open(os.path.join(BASE, v)).read()",
    # una lista di argomenti senza shell
    "return subprocess.run(['mostra', v], capture_output=True).stdout",
    # il testo dentro cui si cerca non e' il modello
    "return str(re.search(r'^a+b$', v) is not None)",
    # un modello che sta nel codice
    "from flask import render_template_string\nreturn render_template_string('<p>{{ v }}</p>', v=v)",
    # una tabella di pandas interrogata con un testo del codice; query() ce l'hanno anche altri oggetti
    "import pandas as pd\ndf = pd.read_csv('/srv/a.csv')\nreturn str(df.query('nome == @v'))",
    "import pandas as pd\nreturn str(archivio.query(v))",
    "try:\n    from yaml import CSafeLoader as Lettore\nexcept ImportError:\n    from yaml import SafeLoader as Lettore\nimport yaml\nreturn str(yaml.load(v, Loader=Lettore))",
    # il JSON senza <, tolto con un ciclo sui segni o con una tabella
    "for c in '<>&':\n    j = j.replace(c, f'\\\\u{ord(c):04x}')\nreturn '<script>const v = ' + j + '</script>'",
    "for c in ('<', '>'):\n    j = j.replace(c, '\\\\u%04x' % ord(c))\nreturn '<script>const v = ' + j + '</script>'",
    "SEGNI = {'<': '\\\\u003c', '>': '\\\\u003e'}\nfor c in SEGNI:\n    j = j.replace(c, SEGNI[c])\nreturn '<script>const v = ' + j + '</script>'",
])
def test_casi_simili_che_non_scattano(corpo):
    assert _tipi(_flow(corpo.replace("for c in", "j = json.dumps(v)\nfor c in") if "j.replace" in corpo else corpo)) == []


@pytest.mark.parametrize(("corpo", "tipo"), [
    # nel ciclo manca proprio il segno <, o quello nuovo se lo porta dietro
    ("j = json.dumps(v)\nfor c in '>&':\n    j = j.replace(c, f'\\\\u{ord(c):04x}')\nreturn '<script>const v = ' + j + '</script>'", "html"),
    ("j = json.dumps(v)\nfor c in '<>&':\n    j = j.replace(c, f'{c} ')\nreturn '<script>const v = ' + j + '</script>'", "html"),
    ("import yaml\nreturn str(list(yaml.load_all(v, Loader=yaml.UnsafeLoader)))", "deserialization"),
    # le formule di pandas sono codice
    ("import pandas as pd\nreturn str(pd.eval(v))", "code"),
    ("import pandas as pd\ndf = pd.read_csv('/srv/a.csv')\ndf = df[df['a'] > 1]\nreturn str(df.query(v))", "code"),
    ("import pandas as pd\ndef scegli(righe: pd.DataFrame, dove):\n    return righe.query(dove, engine='python')\n"
     "return str(scegli(pd.read_csv('/srv/a.csv'), v))", "code"),
    ("import pandas as pd\ndf = pd.read_csv('/srv/a.csv')\nreturn str(df.eval(f'x = a + {v}'))", "code"),
])
def test_casi_simili_che_scattano(corpo, tipo):
    assert _tipi(_flow(corpo)) == [tipo]


@pytest.mark.parametrize(("nome", "basi", "trova"), [
    ("Orari", "yaml.SafeLoader", False), ("Orari", "Righe, yaml.CSafeLoader", False),
    ("SafeLoader", "yaml.Loader", True), ("SafeOrari", "yaml.SafeLoader, yaml.constructor.UnsafeConstructor", True)])
def test_di_una_classe_che_legge_yaml_conta_da_chi_discende(nome, basi, trova):
    """Il nome non prova niente: conta se discende solo dalle classi che leggono dati semplici."""
    testa = TESTA.replace("@app.route", f"import yaml\nclass Righe(yaml.SafeLoader):\n    pass\n\nclass {nome}({basi}):\n    pass\n\n@app.route")
    assert _tipi(_flow(f"return str(yaml.load(v, Loader={nome}))", testa)) == (["deserialization"] if trova else [])


def test_un_testo_messo_in_sys_path_non_sporca_tutto_il_modulo_sys():
    codice = {"a.py": "import sys, argparse\ndef avvia():\n    a = argparse.ArgumentParser().parse_args()\n    sys.path.insert(0, a.cartella)\n",
              "b.py": "import sys, subprocess\ndef b():\n    subprocess.run(sys.executable + ' -V', shell=True)\n"}
    assert flow.analyze(codice)[0] == []


# ------------------------------------------------------------------ pozzi e porte d'ingresso nuove
@pytest.mark.parametrize(("corpo", "tipo", "cwe"), [
    ("from flask import render_template_string\nreturn render_template_string('<p>' + v + '</p>')", "template", "CWE-1336"),
    ("from jinja2 import Environment\nreturn Environment().from_string(v).render()", "template", "CWE-1336"),
    ("return str([r for r in ('a', 'b') if re.search(v, r)])", "regex", "CWE-1333"),
    ("s = requests.Session()\nreturn s.get(v, timeout=5).text", "url", "CWE-918"),
    ("return httpx.stream('GET', v)", "url", "CWE-918"),
    ("return str(pickle.Unpickler(io.BytesIO(base64.b64decode(v))).load())", "deserialization", "CWE-502"),
    ("with zipfile.ZipFile(os.path.join(BASE, v)) as z:\n    return str(z.namelist())", "path", "CWE-22"),
    ("Path(BASE, 'a').rename(CARTELLA / v)\nreturn 'ok'", "path", "CWE-22"),
    ("return '', 302, {'Location': v}", "redirect", "CWE-601"),
])
def test_operazioni_nuove(corpo, tipo, cwe):
    trovati = [f for f in _flow(corpo) if f.rule_id == f"external-to-{tipo}"]
    assert trovati and trovati[0].cwe[0] == cwe


@pytest.mark.parametrize("codice", [
    # aiohttp: la funzione si registra a mano
    "from aiohttp import web\nasync def leggi(request):\n    return web.Response(text=open('/srv/' + request.query['f']).read())\n"
    "def crea():\n    app = web.Application()\n    app.router.add_get('/f', leggi)\n    return app\n",
    # Tornado
    "import tornado.web\nclass F(tornado.web.RequestHandler):\n    def get(self):\n        self.write(open('/srv/' + self.get_query_argument('f')).read())\n",
    # http.server
    "from http.server import BaseHTTPRequestHandler\nclass F(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.wfile.write(open('/srv' + self.path, 'rb').read())\n",
    # AWS Lambda
    "def handler(event, context):\n    return open('/srv/' + event['queryStringParameters']['f']).read()\n",
    # FastAPI: il valore arriva da Depends
    "from fastapi import Depends, FastAPI\napp = FastAPI()\ndef nome(f: str):\n    return f\n@app.get('/f')\ndef leggi(f: str = Depends(nome)):\n    return open('/srv/' + f).read()\n",
])
def test_porte_d_ingresso_nuove(codice):
    assert _tipi(flow.analyze({"app.py": codice})[0]) == ["path"]


_COMANDO = ("import argparse, os, sys\nfrom flask import Flask, request\napp = Flask(__name__)\nap = argparse.ArgumentParser()\n"
            "def main({firma}):\n    {riga}\n    os.system('git log ' + argv[1])\n    return open(argv[0]).read()\n"
            "@app.post('/fai')\ndef fai():\n    return main(request.json['argv'])\n")


@pytest.mark.parametrize("riga", ["argv = sys.argv[1:] if argv is None else argv", "argv = argv or sys.argv[1:]",
                                  "argv = list(sys.argv[1:] if argv is None else argv)",
                                  "if argv is None:\n        argv = sys.argv[1:]", "opzioni = ap.parse_args(argv)"])
def test_la_riga_di_comando_portata_da_una_richiesta(riga):
    """main(argv=None): chi manda la riga di comando a un programma puo' gia' fargli aprire cio' che vuole; i comandi di
    sistema restano segnalati."""
    assert _tipi(flow.analyze({"app.py": _COMANDO.format(firma="argv=None", riga=riga)})[0]) == ["shell"]


@pytest.mark.parametrize(("firma", "riga"), [("argv", "opzioni = ap.parse_args(sys.argv[1:])"), ("argv=None", "argv = argv or []"),
                                             ("argv=None", "altro = sys.argv[1:]"), ("argv", "argv = argv or sys.argv[1:]")])
def test_un_elenco_che_non_e_la_riga_di_comando(firma, riga):
    assert _tipi(flow.analyze({"app.py": _COMANDO.format(firma=firma, riga=riga)})[0]) == ["path", "shell"]


def test_il_contenuto_di_un_file_non_e_il_suo_nome():
    codice = ("import os\nfrom pathlib import Path\nfrom flask import Flask, request\napp = Flask(__name__)\nBASE = Path('/srv')\n"
              "@app.get('/x')\ndef x():\n    p = BASE / os.path.basename(request.args['f'])\n    os.system('git tag ' + {})\n    return ''\n")
    for letto in ("p.read_text()", "p.read_bytes().decode()", "open(p).read()"):
        assert flow.analyze({"app.py": codice.format(letto)})[0] == [], letto
    assert _tipi(flow.analyze({"app.py": codice.format("p.name")})[0]) == ["shell"]


@pytest.mark.parametrize(("metodo", "trova"), [("lancia_comando", True), ("exec_module", False), ("emit", False), ("find_module", False)])
def test_un_metodo_col_nome_di_quelli_di_python_non_si_indovina(metodo, trova):
    """`x.lancia_comando(v)` puo' essere solo l'unico metodo del progetto con quel nome; `x.exec_module(v)` no."""
    altro = f"import os\nclass Cosa:\n    def {metodo}(self, t):\n        os.system('git tag ' + t)\n"
    trovati = flow.analyze({"app.py": TESTA + f"    app.config['X'].{metodo}(v)\n", "cosa.py": altro})[0]
    assert _tipi(trovati) == (["shell"] if trova else [])


@pytest.mark.parametrize("riga", ["os.system('git tag ' + v)", "urllib.request.urlopen(v)", "requests.get(v)"])
def test_una_funzione_di_libreria_non_e_il_metodo_del_progetto_con_lo_stesso_nome(riga):
    altro = "class Terminale:\n    def system(self, t):\n        return 1\n\n    def urlopen(self, t):\n        return 1\n"
    trovati = flow.analyze({"app.py": "import urllib.request\n" + TESTA + f"    {riga}\n", "cosa.py": altro})[0]
    assert len(trovati) == 1


@pytest.mark.parametrize(("righe", "trova"), [
    ("s.righe = v\nopen(s.cartella + '/fine.json', 'w')", False),
    ("s.righe.append(v)\nopen(s.cartella + '/fine.json', 'w')", False),
    ("if v:\n    s.righe = v\nopen(s.cartella + '/fine.json', 'w')", False),
    ("s.nome = v\nopen(s.nome)", True),
    ("s.nomi.append(v)\ns.nomi.append('a')\nopen(s.nomi[0])", True),
    ("if len(v) > 3:\n    s.nome = v\nopen(s.nome)", True),
    ("s.nome = v\ns.altro = 'a'\nopen(s.nome)", True),
    ("s.nome = v\nsalva(s)", True),
    ("s.uno.nome = v\nopen(s.uno.nome)", True),
    ("s = v\ns.nome = 'a'\nopen(s.altro)", True),
    ("s.nome = v\nt = s\nopen(t.nome)", True),
])
def test_un_campo_sporco_non_sporca_gli_altri(righe, trova):
    trovati = _flow("s = crea()\n" + righe, TESTA.replace("@app.route", "def salva(s):\n    open(s.nome)\n\n@app.route"))
    assert _tipi(trovati) == (["path"] if trova else [])


@pytest.mark.parametrize(("chiamata", "trova"), [
    ("crea('a', titolo=v)", False), ("crea('a', titolo='b', percorso=v)", True), ("crea('a', **{'percorso': v})", True),
    ("crea('a', **json.loads(v))", True), ("crea('a', titolo=v, **request.args)", True), ("crea(v)", False),
    ("Scheda(**{'titolo': v}, percorso='/srv/a')", False), ("Scheda(**request.args, percorso='/srv/a')", False),
    ("Scheda(titolo='a', **request.args)", True),
])
def test_i_nomi_passati_con_due_asterischi(chiamata, trova):
    """`def crea(nome, **altro): Scheda(**altro)`: arriva a `percorso` solo cio' che qualcuno chiama `percorso`."""
    testa = TESTA.replace("@app.route", "class Scheda:\n    def __init__(self, titolo='', percorso=None):\n"
                          "        self.testo = open(percorso).read() if percorso else titolo\n\n"
                          "def crea(nome, **altro):\n    altro.pop('data', None)\n    return Scheda(**altro)\n\n@app.route")
    assert _tipi(_flow(chiamata, testa)) == (["path"] if trova else [])


def test_dizionari_uno_dentro_l_altro_in_un_ciclo():
    """Un'espressione letta pezzo per pezzo mette il risultato di prima dentro quello nuovo: il tempo non deve raddoppiare a
    ogni giro (qui non finiva), e il dato di fuori in fondo si vede ancora."""
    giro = "".join(f"        while 'o{n}' in v:\n            a = {{'op': 'o{n}', 'lhs': a, 'rhs': a}}\n" for n in range(6))
    codice = ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.get('/x')\ndef x():\n"
              f"    v = request.args['v']\n    a = {{'nome': v}}\n    for _ in range(9):\n{giro}    os.system('git tag ' + {{}})\n")
    for usato in ("a['nome']", "a['lhs']['lhs']['nome']", "str(a)"):
        assert _tipi(flow.analyze({"app.py": codice.replace("{}", usato)})[0]) == ["shell"], usato


def test_server_di_python_derivato(tmp_path):
    """class Server(ThreadingHTTPServer): anche in un altro file, anche con l'indirizzo scritto nel suo __init__."""
    from tcv.tools.ascolto import Ascolti
    server = "from http.server import ThreadingHTTPServer\nclass Server(ThreadingHTTPServer):\n    daemon_threads = True\n"
    con_init = ("from http.server import ThreadingHTTPServer\nfrom g import F\nclass Server(ThreadingHTTPServer):\n"
                "    def __init__(self, porta):\n        super().__init__(({host}, porta), F)\n")
    gestore = "from http.server import BaseHTTPRequestHandler\nclass F(BaseHTTPRequestHandler):\n    pass\n"

    def avvii(file):
        return [(a.dove, a.locale) for a in Ascolti(tmp_path, sorted(file), file).avvii]
    for host, locale in (("'127.0.0.1'", True), ("''", False)):
        avvio = f"from g import F\nfrom s import Server\nServer(({host}, 8000), F).serve_forever()\n"
        assert avvii({"a.py": avvio, "g.py": gestore, "s.py": server}) == [("a.py:3", locale)]
        dentro = {"a.py": "from s import Server\nServer(8000).serve_forever()\n", "g.py": gestore, "s.py": con_init.format(host=host)}
        assert avvii(dentro) == [("s.py:5", locale)]
    assert avvii({"a.py": "from s import Server\nServer(8000)\n", "s.py": "class Server:\n    pass\n"}) == []


def test_server_di_python_solo_su_questo_computer(tmp_path):
    from tcv.tools.ascolto import Ascolti
    codice = ("from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\nclass F(BaseHTTPRequestHandler):\n    pass\n"
              "ThreadingHTTPServer(({host}, 8000), F).serve_forever()\n")
    qui = Ascolti(tmp_path, ["s.py"], {"s.py": codice.format(host="'127.0.0.1'")})
    assert [a.dove for a in qui.servito_solo_qui("s.py") or []] == ["s.py:4"]
    for fuori in ("''", "'0.0.0.0'", "HOST"):
        assert Ascolti(tmp_path, ["s.py"], {"s.py": codice.format(host=fuori)}).servito_solo_qui("s.py") is None
