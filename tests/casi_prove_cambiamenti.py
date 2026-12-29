"""Un elenco scritto nel codice e chi lo cambia: i casi di tcv.prove.cambiamenti, in Python e in JavaScript.

Ogni caso ha lo stesso controllo valido (`if o not in AMMESSI`, `MAPPA.get(...)`) e, da un'altra parte, un pezzo di
codice che usa quell'elenco. In CAMBIANO ci aggiunge qualcosa: il controllo non prova niente. In LEGGONO lo guarda
soltanto. I casi di Python li usa test_prove_cambiamenti.py, quelli di JavaScript test_prove_js.py."""

import textwrap

# ------------------------------------------------------------------------------------------------ Python
QUERY = "return str(db.execute('select * from t order by ' + o).fetchall())  # QUI"
AMMESSI = "AMMESSI = {'nome', 'data'}\n"
LISTA = "AMMESSI = ['nome', 'data']\n"
MAPPA = "MAPPA = {'n': 'nome'}\n"
ELENCHI = "MAPPA = {'a': ['nome'], 'b': ['data']}\n"
SCRIVE = "@app.post('/m')\ndef m():\n    "


def rotta(testa, corpo):
    return testa.rstrip("\n") + "\n@app.get('/x')\ndef x():\n" + textwrap.indent(corpo.strip("\n"), "    ") + "\n"


def insieme(altro, testa=AMMESSI):
    return rotta(testa + altro + "\n", "o = request.args['o']\nif o not in AMMESSI:\n    abort(400)\n" + QUERY)


def mappa(altro, testa=MAPPA):
    return rotta(testa + altro + "\n", "o = MAPPA.get(request.args['o'], 'nome')\n" + QUERY)


def elenchi(altro):
    return rotta(ELENCHI + altro + "\n", "o = request.args['o']\nif o not in MAPPA['a']:\n    abort(400)\n" + QUERY)


def locale(prima, testa=""):
    """L'elenco e' una variabile della funzione."""
    return rotta(testa, "o = request.args['o']\nlecite = ['nome', 'data']\n" + prima + "\nif o not in lecite:\n    abort(400)\n" + QUERY)


def classe(corpo, altro=""):
    return "class Vista:\n" + textwrap.indent(corpo.strip("\n"), "    ") + "\n" + altro + "\n@app.get('/x')\ndef x():\n    v = Vista()\n    return v.elenca()\n"


ELENCA = "def elenca(self):\n    o = request.args['o']\n    if o not in self.colonne:\n        abort(400)\n    " + QUERY + "\n"
NEL_COSTRUTTORE = "def __init__(self):\n    self.colonne = ['nome', 'data']\n"

CAMBIANO = {
    "chiave con quadre": mappa(SCRIVE + "MAPPA[request.form['k']] = request.form['v']\n    return ''"),
    "chiave con quadre doppie": mappa(SCRIVE + "MAPPA[C[request.form['k']]] = request.form['v']\n    return ''"),
    "chiave con parentesi": mappa(SCRIVE + "MAPPA[f(request.form['k'])[0]] = request.form['v']\n    return ''"),
    "assegnazione su piu' righe": mappa(SCRIVE + "MAPPA[\n        request.form['k']\n    ] = request.form['v']\n    return ''"),
    "assegnazione a coppia": mappa(SCRIVE + "MAPPA['x'], altro = request.form['v'], 1\n    return ''"),
    "assegnazione a catena": mappa(SCRIVE + "y = MAPPA['x'] = request.form['v']\n    return y"),
    "con tipo": mappa(SCRIVE + "MAPPA['x']: str = request.form['v']\n    return ''"),
    "giro che scrive": mappa(SCRIVE + "for MAPPA['x'] in request.form.values():\n        pass\n    return ''"),
    "con with": mappa(SCRIVE + "with open('x') as MAPPA['x']:\n        pass\n    return ''"),
    "metodo a parte": mappa(SCRIVE + "agg = MAPPA.update\n    agg(request.form)\n    return ''"),
    "dict.update": mappa(SCRIVE + "dict.update(MAPPA, request.form)\n    return ''"),
    "setitem": mappa(SCRIVE + "MAPPA.__setitem__('x', request.form['v'])\n    return ''"),
    "operator.setitem": mappa("import operator\n" + SCRIVE + "operator.setitem(MAPPA, 'x', request.form['v'])\n    return ''"),
    "passata a chi scrive": mappa("def scrivi(m, k, v):\n    m[k] = v\n" + SCRIVE + "scrivi(MAPPA, 'x', request.form['v'])\n    return ''"),
    "passata a chi scrive per nome": mappa("def scrivi(k, v, m):\n    m[k] = v\n" + SCRIVE + "scrivi('x', request.form['v'], m=MAPPA)\n    return ''"),
    "valore predefinito": mappa("def scrivi(k, v, m=MAPPA):\n    m[k] = v\n" + SCRIVE + "scrivi('x', request.form['v'])\n    return ''"),
    "restituita": mappa("def dammi():\n    return MAPPA\n" + SCRIVE + "dammi()['x'] = request.form['v']\n    return ''"),
    "altro nome": mappa(SCRIVE + "q = MAPPA\n    q['x'] = request.form['v']\n    return ''"),
    "altro nome a coppia": mappa(SCRIVE + "q, z = MAPPA, 1\n    q['x'] = request.form['v']\n    return ''"),
    "altro nome con scelta": mappa(SCRIVE + "q = MAPPA if z else {}\n    q['x'] = request.form['v']\n    return ''"),
    "altro nome con or": mappa(SCRIVE + "q = MAPPA or {}\n    q['x'] = request.form['v']\n    return ''"),
    "altro nome walrus": mappa(SCRIVE + "if (q := MAPPA):\n        q['x'] = request.form['v']\n    return ''"),
    "dentro un altro contenitore": mappa("TUTTE = {'m': MAPPA}\n" + SCRIVE + "TUTTE['m']['x'] = request.form['v']\n    return ''"),
    "in un giro": mappa(SCRIVE + "for q in (MAPPA,):\n        q['x'] = request.form['v']\n    return ''"),
    "attributo di una classe": mappa("class S:\n    mappa = MAPPA\n" + SCRIVE + "S.mappa['x'] = request.form['v']\n    return ''"),
    "attributo di self": mappa(
        "class S:\n    def __init__(self):\n        self.mappa = MAPPA  # la stessa\n    def m(self, v):\n        self.mappa['x'] = v\n"
    ),
    "lista dentro append": elenchi(SCRIVE + "MAPPA['a'].append(request.form['v'])\n    return ''"),
    "lista dentro +=": elenchi(SCRIVE + "MAPPA['a'] += [request.form['v']]\n    return ''"),
    "lista dentro fetta": elenchi(SCRIVE + "MAPPA['a'][:] = [request.form['v']]\n    return ''"),
    "lista dentro con get": elenchi(SCRIVE + "MAPPA.get('a').append(request.form['v'])\n    return ''"),
    "lista dentro con giro": elenchi(SCRIVE + "for v in MAPPA.values():\n        v.append(request.form['v'])\n    return ''"),
    "lista dentro altro nome": elenchi(SCRIVE + "v = MAPPA['a']\n    v.append(request.form['v'])\n    return ''"),
    "insieme add a parte": insieme(SCRIVE + "agg = AMMESSI.add\n    agg(request.form['v'])\n    return ''"),
    "insieme mappato": insieme(SCRIVE + "list(map(AMMESSI.add, request.form.getlist('v')))\n    return ''"),
    "insieme passato": insieme("def cresci(s, v):\n    s.add(v)\n" + SCRIVE + "cresci(AMMESSI, request.form['v'])\n    return ''"),
    "insieme |=": insieme("def f():\n    global AMMESSI\n    AMMESSI |= {request.form['v']}\n"),
    "insieme symmetric": insieme(SCRIVE + "AMMESSI.symmetric_difference_update({request.form['v']})\n    return ''"),
    "insieme __ior__": insieme(SCRIVE + "AMMESSI.__ior__({request.form['v']})\n    return ''"),
    "lista fetta": insieme(SCRIVE + "AMMESSI[len(AMMESSI):] = [request.form['v']]\n    return ''", LISTA),
    "heap": insieme("import heapq\n" + SCRIVE + "heapq.heappush(AMMESSI, request.form['v'])\n    return ''", LISTA),
    "bisect": insieme("import bisect\n" + SCRIVE + "bisect.insort(AMMESSI, request.form['v'])\n    return ''", LISTA),
    "locale altro nome": locale("altre = lecite\naltre.append(request.args['x'])"),
    "locale metodo a parte": locale("agg = lecite.append\nagg(request.args['x'])"),
    "locale map": locale("list(map(lecite.append, request.args.getlist('x')))"),
    "locale passata": locale("cresci(lecite, request.args['x'])", testa="def cresci(s, v):\n    s.append(v)\n"),
    "locale extend": locale("lecite.extend(request.args.getlist('x'))"),
    "locale +=": locale("lecite += request.args.getlist('x')"),
    "locale fetta": locale("lecite[len(lecite):] = request.args.getlist('x')"),
    "locale coppia": locale("altre, z = lecite, 1\naltre.append(request.args['x'])"),
    "locale in dizionario": locale("d = {'c': lecite}\nd['c'].append(request.args['x'])"),
    "locale in elenco di elenchi": locale("for q in [lecite]:\n    q.append(request.args['x'])"),
    "locale scelta": locale("altre = lecite if z else []\naltre.append(request.args['x'])"),
    "locale or": locale("altre = lecite or []\naltre.append(request.args['x'])"),
    "locale walrus": locale("if (altre := lecite):\n    altre.append(request.args['x'])"),
    "locale heapq": locale("import heapq\nheapq.heappush(lecite, request.args['x'])"),
    "locale list.append": locale("list.append(lecite, request.args['x'])"),
    "locale setitem": locale("lecite.__setitem__(0, request.args['x'])"),
    "locale funzione dentro": locale("def f():\n    lecite.append(request.args['x'])\nf()"),
    "locale lambda dentro": locale("f = lambda v: lecite.append(v)\nf(request.args['x'])"),
    "locale comprensione": locale("[lecite.append(v) for v in request.args.getlist('x')]"),
    "locale attributo": locale("g.l = lecite\ng.l.append(request.args['x'])"),
    "locale con mappa": rotta("", "m = {'n': 'nome'}\naltra = m\naltra[request.args['k']] = request.args['v']\no = m.get(request.args['o'], 'nome')\n" + QUERY),
    "locale con mappa update": rotta("", "m = {'n': 'nome'}\nm |= request.args\no = m.get(request.args['o'], 'nome')\n" + QUERY),
    "campo aggiunto altrove": classe(NEL_COSTRUTTORE + "def cresci(self, v):\n    self.colonne.append(v)\n" + ELENCA),
    "campo quadre": classe(NEL_COSTRUTTORE + "def cresci(self, v):\n    self.colonne[len(self.colonne[0:]):] = [v]\n" + ELENCA),
    "campo altro nome": classe(NEL_COSTRUTTORE + "def cresci(self, v):\n    c = self.colonne\n    c.append(v)\n" + ELENCA),
    "campo restituito": classe(
        NEL_COSTRUTTORE + "def dammi(self):\n    return self.colonne\n" + ELENCA,
        "@app.post('/y')\ndef y():\n    Vista().dammi().append(request.args['x'])\n    return ''\n",
    ),
    "campo da fuori": classe(NEL_COSTRUTTORE + ELENCA, "def altro(v):\n    v.colonne.append(request.args['x'])\n"),
    "campo passato": classe(NEL_COSTRUTTORE + "def cresci(self, v):\n    aggiungi(self.colonne, v)\n" + ELENCA, "def aggiungi(c, v):\n    c.append(v)\n"),
    "campo metodo a parte": classe(NEL_COSTRUTTORE + "def cresci(self, v):\n    list(map(self.colonne.append, v))\n" + ELENCA),
    "costante di classe coppia": classe("colonne = ['nome']\ndef cresci(self, v):\n    a, b = self.colonne, 1\n    a.append(v)\n" + ELENCA),
    "costante di classe quadre": classe("colonne = ['nome']\ndef cresci(self, v):\n    self.colonne[f(v)[0]:] = [v]\n" + ELENCA),
    "costante di classe da cls": classe("colonne = ['nome']\n@classmethod\ndef cresci(cls, v):\n    insort(cls.colonne, v)\n" + ELENCA),
    "generatore che risponde": rotta(
        AMMESSI + "def valido(o):\n    if o not in AMMESSI:\n        return\n    yield o\n",
        "o = request.args['o']\nif not valido(o):\n    abort(400)\n" + QUERY,
    ),
    "generatore non torna": rotta(
        AMMESSI + "def rifiuta():\n    yield 1\n    raise ValueError\n", "o = request.args['o']\nif o not in AMMESSI:\n    rifiuta()\n" + QUERY
    ),
    "with che controlla dopo": rotta(
        AMMESSI + "@contextlib.contextmanager\ndef controlla(o):\n    yield\n    if o not in AMMESSI:\n        abort(400)\n",
        "o = request.args['o']\nwith controlla(o):\n    " + QUERY,
    ),
    "elenco con add altrove": rotta(
        AMMESSI + "def registra(c):\n    AMMESSI.add(c)\n@app.post('/r')\ndef r():\n    registra(request.args['c'])\n    return ''\n",
        "o = request.args['o']\nif o not in AMMESSI:\n    abort(400)\n" + QUERY,
    ),
    "elenco con |= altrove": rotta(
        AMMESSI + "def carica():\n    global AMMESSI\n    AMMESSI |= set(open('x').read().split())\n",
        "o = request.args['o']\nif o not in AMMESSI:\n    abort(400)\n" + QUERY,
    ),
    "elenco fatto con il dato": rotta(
        AMMESSI, "o = request.args['o']\nlecite = [*AMMESSI, request.args['extra']]\nif o not in lecite:\n    abort(400)\n" + QUERY
    ),
    "setdefault": rotta("MAPPA = {'n': 'nome'}\n", "k = request.args['o']\no = MAPPA.setdefault(k, k)\n" + QUERY),
    "mappa che cresce": rotta(
        "MAPPA = {'n': 'nome'}\n@app.post('/m')\ndef m():\n    MAPPA[request.form['k']] = request.form['v']\n    return ''\n",
        "o = MAPPA.get(request.args['o'], 'nome')\n" + QUERY,
    ),
    "mappa aggiornata": rotta("MAPPA = {'n': 'nome'}\nMAPPA.update(request_config())\n", "o = MAPPA.get(request.args['o'], 'nome')\n" + QUERY),
    "funzione generatrice": rotta(
        AMMESSI + "def controlla(o):\n    if o not in AMMESSI:\n        abort(400)\n    yield o\n", "o = request.args['o']\ncontrolla(o)\n" + QUERY
    ),
    "funzione mai chiamata": rotta(AMMESSI + "def controlla(o):\n    if o not in AMMESSI:\n        abort(400)\n", "o = request.args['o']\ncontrolla\n" + QUERY),
    "lambda non chiamata": rotta(AMMESSI, "o = request.args['o']\ncontrollo = lambda: o in AMMESSI or abort(400)\n" + QUERY),
    "controllo in un filo a parte": rotta(
        AMMESSI + "import threading\ndef controlla(o):\n    if o not in AMMESSI:\n        abort(400)\n",
        "o = request.args['o']\nthreading.Thread(target=controlla, args=(o,)).start()\n" + QUERY,
    ),
    "ridefinita dopo": rotta(
        AMMESSI + "def controlla(o):\n    if o not in AMMESSI:\n        abort(400)\ndef controlla(o):\n    return o\n",
        "o = request.args['o']\ncontrolla(o)\n" + QUERY,
    ),
}

LEGGONO = {
    "elenco solo letto": insieme(SCRIVE + "return ', '.join(sorted(AMMESSI))"),
    "mappa solo letta": mappa(SCRIVE + "return str({k: v for k, v in MAPPA.items()})"),
    "mappa in un modello": mappa(SCRIVE + "return render_template('x.html', voci=MAPPA)"),
    "elenco in jsonify": insieme(SCRIVE + "return jsonify(list(AMMESSI))"),
    "len e min": insieme(SCRIVE + "return str(len(AMMESSI)) + min(AMMESSI)"),
    "altro elenco fatto da questo": insieme("TUTTI = AMMESSI | {'id'}\n"),
    "confronto": insieme(SCRIVE + "return 'si' if set(request.form) <= AMMESSI else 'no'"),
    "locale solo letto": locale("n = len(lecite)"),
    "locale in un modello": locale("t = render_template_string('x', voci=lecite)"),
    "campo solo letto": classe(NEL_COSTRUTTORE + "def quante(self):\n    return len(self.colonne)\n" + ELENCA),
    "campo in un testo": classe(NEL_COSTRUTTORE + "def testo(self):\n    return ', '.join(self.colonne)\n" + ELENCA),
    "costante di classe": classe("colonne = ['nome']\ndef testo(self):\n    return ', '.join(self.colonne)\n" + ELENCA),
}

# Un altro file: {nome: (app.py, {modulo: codice})}
CONFIG = "COLONNE = ['nome', 'data']\nMAPPA = {'n': 'nome'}\nclass Regole:\n    colonne = ['nome']\n"
RICHIESTA = "from flask import request\n"


def da_config(imp="from config import COLONNE, MAPPA", usa="COLONNE"):
    return rotta(imp + "\n", f"o = request.args['o']\nif o not in {usa}:\n    abort(400)\n" + QUERY)


def mappa_da_config():
    return rotta("from config import MAPPA\n", "o = MAPPA.get(request.args['o'], 'nome')\n" + QUERY)


CAMBIANO_ALTROVE = {
    "altro file import": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "import app\nfrom config import COLONNE\ndef f():\n    q = COLONNE\n    q.append(request.args['x'])\n"},
    ),
    "altro file as": (da_config(), {"config": CONFIG, "altro": RICHIESTA + "from config import COLONNE as C\ndef f():\n    C.insert(0, request.args['x'])\n"}),
    "altro file as passata": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import COLONNE as C\ndef g(c, v):\n    c.append(v)\ndef f():\n    g(C, request.args['x'])\n"},
    ),
    "altro file modulo": (da_config(), {"config": CONFIG, "altro": RICHIESTA + "import config\ndef f():\n    config.COLONNE[0:0] = [request.args['x']]\n"}),
    "altro file modulo as": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "import config as c\ndef f():\n    list(map(c.COLONNE.append, request.args))\n"},
    ),
    "altro file stella": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import *\ndef f():\n    q, z = COLONNE, 1\n    q.append(request.args['x'])\n"},
    ),
    "altro file mappa quadre": (
        mappa_da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import MAPPA\ndef f():\n    MAPPA[request.args['k']] = request.args['v']\n"},
    ),
    "altro file mappa as quadre": (
        mappa_da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import MAPPA as M\ndef f():\n    M[request.args['k']] = request.args['v']\n"},
    ),
    "altro file mappa as update": (
        mappa_da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import MAPPA as M\ndef f():\n    M.update(request.args)\n"},
    ),
    "altro file |= as": (mappa_da_config(), {"config": CONFIG, "altro": RICHIESTA + "import config as c\ndef f():\n    c.MAPPA |= request.args\n"}),
    "altro file di mezzo": (
        da_config("from pacco import COLONNE"),
        {
            "config": CONFIG,
            "pacco____init__": "from config import COLONNE\n",
            "altro": RICHIESTA + "from pacco import COLONNE as C\ndef f():\n    C.append(request.args['x'])\n",
        },
    ),
    "funzione di un altro file": (
        da_config(),
        {
            "config": CONFIG,
            "aiuti": "def cresci(c, v):\n    c.append(v)\n",
            "altro": RICHIESTA + "from aiuti import cresci\nfrom config import COLONNE\ndef f():\n    cresci(COLONNE, request.args['x'])\n",
        },
    ),
    "classe di un altro file": (
        da_config("from config import Regole", "Regole.colonne"),
        {"config": CONFIG, "altro": RICHIESTA + "from config import Regole as G\ndef f():\n    q = G.colonne\n    q.append(request.args['x'])\n"},
    ),
    "registro tenuto da un oggetto": (
        da_config(),
        {
            "config": CONFIG,
            "altro": RICHIESTA
            + "from config import COLONNE\nclass K:\n    def __init__(self, c):\n        self.c = c\n    def f(self):\n        self.c.append(request.args['x'])\nk = K(COLONNE)\n",
        },
    ),
    "registro di un dataclass": (
        da_config(),
        {
            "config": CONFIG,
            "altro": RICHIESTA
            + "from dataclasses import dataclass\nfrom config import COLONNE\n@dataclass\nclass K:\n    c: list\nk = K(COLONNE)\ndef f():\n    k.c.append(request.args['x'])\n",
        },
    ),
    "file illeggibile": (da_config(), {"config": CONFIG, "altro": "from config import COLONNE\nprint 'vecchio'\nq = COLONNE\n"}),
}

LEGGONO_ALTROVE = {
    "altro file che legge": (da_config(), {"config": CONFIG, "altro": RICHIESTA + "from config import COLONNE\ndef f():\n    return ', '.join(COLONNE)\n"}),
    "altro file che gira": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import COLONNE\ndef f():\n    for c in COLONNE:\n        print(c)\n"},
    ),
    "altro elenco con lo stesso nome": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "import config\nCOLONNE = []\ndef f():\n    q = [COLONNE]\n    q[0].append(request.args['x'])\n"},
    ),
    "dato a una libreria": (
        da_config(),
        {
            "config": CONFIG,
            "altro": RICHIESTA + "import json\nfrom config import COLONNE, MAPPA\ndef f():\n    return json.dumps({'c': COLONNE, 'm': MAPPA})\n",
        },
    ),
    "mappa letta": (mappa_da_config(), {"config": CONFIG, "altro": RICHIESTA + "from config import MAPPA as M\ndef f():\n    return [M[k] for k in M]\n"}),
    "classe che legge": (
        da_config(),
        {"config": CONFIG, "altro": RICHIESTA + "from config import COLONNE\nclass K:\n    def __init__(self, c):\n        self.n = len(c)\nk = K(COLONNE)\n"},
    ),
}

# ------------------------------------------------------------------------------------------------ JavaScript
CERCA = "return res.json(await db.query('select * from t order by ' + o)); // QUI"
JS_AMMESSI = "const AMMESSI = ['nome', 'data'];\n"
JS_INSIEME = "const AMMESSI = new Set(['nome']);\n"
JS_MAPPA = "const MAPPA = { n: 'nome' };\n"
JS_ELENCHI = "const MAPPA = { a: ['nome'], b: ['data'] };\n"
CRESCI = "function cresci(s, v) { s.push(v); }\n"


def js_rotta(corpo, via="get('/x'"):
    return f"app.{via}, async (req, res) => {{\n" + textwrap.indent(corpo.strip("\n"), "  ") + "\n});\n"


def scrive(corpo):
    return js_rotta(corpo + "\nres.end();", "post('/m'")


USA = js_rotta("const o = String(req.query.o);\nif (!AMMESSI.includes(o)) return res.sendStatus(400);\n" + CERCA)
USA_INSIEME = USA.replace("includes", "has")
USA_MAPPA = js_rotta("const k = String(req.query.o);\nif (!Object.hasOwn(MAPPA, k)) return res.sendStatus(400);\nconst o = MAPPA[k];\n" + CERCA)
USA_ELENCHI = js_rotta("const o = String(req.query.o);\nif (!MAPPA.a.includes(o)) return res.sendStatus(400);\n" + CERCA)


def js_elenco(altro):
    return JS_AMMESSI + altro + USA


def js_mappa(altro):
    return JS_MAPPA + altro + USA_MAPPA


def js_elenchi(altro):
    return JS_ELENCHI + altro + USA_ELENCHI


def js_locale(prima, testa=""):
    return testa + js_rotta(
        "const o = String(req.query.o);\nconst lecite = ['nome', 'data'];\n" + prima + "\nif (!lecite.includes(o)) return res.sendStatus(400);\n" + CERCA
    )


JS_CAMBIANO = {
    "push": js_elenco(scrive("AMMESSI.push(req.body.v);")),
    "push?.": js_elenco(scrive("AMMESSI?.push(req.body.v);")),
    "quadre push": js_elenco(scrive("AMMESSI['push'](req.body.v);")),
    "length indice": js_elenco(scrive("AMMESSI[AMMESSI.length] = req.body.v;")),
    "indice con quadre": js_elenco(scrive("AMMESSI[C[req.body.k]] = req.body.v;")),
    "altro nome": js_elenco(scrive("const q = AMMESSI;\nq.push(req.body.v);")),
    "altro nome con ||": js_elenco(scrive("const q = AMMESSI || [];\nq.push(req.body.v);")),
    "altro nome con ?:": js_elenco(scrive("const q = z ? AMMESSI : [];\nq.push(req.body.v);")),
    "altro nome coppia": js_elenco(scrive("const [q] = [AMMESSI];\nq.push(req.body.v);")),
    "in un oggetto": js_elenco("const TUTTO = { AMMESSI };\n" + scrive("TUTTO.AMMESSI.push(req.body.v);")),
    "in un oggetto con altro nome": js_elenco("const TUTTO = { c: AMMESSI };\n" + scrive("TUTTO.c.push(req.body.v);")),
    "passata": js_elenco(CRESCI + scrive("cresci(AMMESSI, req.body.v);")),
    "passata a freccia": js_elenco("const cresci = (s, v) => s.push(v);\n" + scrive("cresci(AMMESSI, req.body.v);")),
    "passata con riserva": js_elenco("function cresci(v, s = AMMESSI) { s.push(v); }\n" + scrive("cresci(req.body.v);")),
    "restituita": js_elenco("function dammi() { return AMMESSI; }\n" + scrive("dammi().push(req.body.v);")),
    "restituita da freccia": js_elenco("const dammi = () => AMMESSI;\n" + scrive("dammi().push(req.body.v);")),
    "push.apply": js_elenco(scrive("Array.prototype.push.apply(AMMESSI, req.body.v);")),
    "push.call": js_elenco(scrive("[].push.call(AMMESSI, req.body.v);")),
    "Reflect.apply": js_elenco(scrive("Reflect.apply([].push, AMMESSI, req.body.v);")),
    "forEach con push": js_elenco(scrive("req.body.v.forEach((x) => AMMESSI.push(x));")),
    "forEach con metodo": js_elenco(scrive("req.body.v.forEach(AMMESSI.push, AMMESSI);")),
    "bind": js_elenco(scrive("const agg = AMMESSI.push.bind(AMMESSI);\nagg(req.body.v);")),
    "for of": js_elenco(scrive("for (const q of [AMMESSI]) q.push(req.body.v);")),
    "splice": js_elenco(scrive("AMMESSI.splice(0, 0, req.body.v);")),
    "this": js_elenco("class S { constructor() { this.c = AMMESSI; } m(v) { this.c.push(v); } }\n" + scrive("new S().m(req.body.v);")),
    "mappa quadre": js_mappa(scrive("MAPPA[String(req.body['k'])] = req.body.v;")),
    "mappa quadre doppie": js_mappa(scrive("MAPPA[C[req.body['k']]] = req.body.v;")),
    "mappa assign": js_mappa(scrive("Object.assign(MAPPA, req.body);")),
    "mappa assign a capo": js_mappa(scrive("Object.assign(\n  MAPPA,\n  req.body,\n);")),
    "mappa ??=": js_mappa(scrive("MAPPA[req.body.k] ??= req.body.v;")),
    "mappa ||=": js_mappa(scrive("MAPPA[req.body.k] ||= req.body.v;")),
    "mappa Reflect.set": js_mappa(scrive("Reflect.set(MAPPA, req.body.k, req.body.v);")),
    "mappa defineProperty": js_mappa(scrive("Object.defineProperty(MAPPA, req.body.k, { value: req.body.v });")),
    "mappa destrutturata": js_mappa(scrive("({ v: MAPPA.x } = req.body);")),
    "mappa in un giro": js_mappa(scrive("for (MAPPA.x of req.body.v) { }")),
    "mappa Object.entries che scrive": js_mappa(scrive("Object.entries(req.body).forEach(([k, v]) => { MAPPA[k] = v; });")),
    "mappa reduce": js_mappa(scrive("Object.keys(req.body).reduce((acc, k) => { acc[k] = req.body[k]; return acc; }, MAPPA);")),
    "mappa merge di lodash": js_mappa("const _ = require('lodash');\n" + scrive("_.merge(MAPPA, req.body);")),
    "mappa set di lodash": js_mappa("const _ = require('lodash');\n" + scrive("_.set(MAPPA, req.body.k, req.body.v);")),
    "mappa extend": js_mappa("const extend = require('extend');\n" + scrive("extend(MAPPA, req.body);")),
    "annidata push": js_elenchi(scrive("MAPPA.a.push(req.body.v);")),
    "annidata quadre push": js_elenchi(scrive("MAPPA[req.body.k].push(req.body.v);")),
    "annidata altro nome": js_elenchi(scrive("const q = MAPPA.a;\nq.push(req.body.v);")),
    "annidata destrutturata": js_elenchi(scrive("const { a } = MAPPA;\na.push(req.body.v);")),
    "annidata values": js_elenchi(scrive("Object.values(MAPPA).forEach((q) => q.push(req.body.v));")),
    "annidata for of": js_elenchi(scrive("for (const q of Object.values(MAPPA)) q.push(req.body.v);")),
    "annidata for in": js_elenchi(scrive("for (const k in MAPPA) MAPPA[k].push(req.body.v);")),
    "annidata find": js_elenchi(scrive("Object.values(MAPPA).find((q) => q.length).push(req.body.v);")),
    "annidata copia superficiale": js_elenchi(scrive("const q = { ...MAPPA };\nq.a.push(req.body.v);")),
    "insieme add": JS_INSIEME + scrive("[req.body.v].forEach(AMMESSI.add, AMMESSI);") + USA_INSIEME,
    "insieme altro nome": JS_INSIEME + scrive("const q = AMMESSI; q.add(req.body.v);") + USA_INSIEME,
    "insieme passato": JS_INSIEME + "function c(s, v) { s.add(v); }\n" + scrive("c(AMMESSI, req.body.v);") + USA_INSIEME,
    "mappa Map set": "const MAPPA = new Map([['n', 'nome']]);\n"
    + scrive("const q = MAPPA; q.set(req.body.k, req.body.v);")
    + js_rotta("const o = MAPPA.get(String(req.query.o));\nif (o === undefined) return res.sendStatus(400);\n" + CERCA),
    "locale altro nome": js_locale("const q = lecite;\nq.push(req.query.x);"),
    "locale ||": js_locale("const q = lecite || [];\nq.push(req.query.x);"),
    "locale in oggetto": js_locale("const d = { c: lecite };\nd.c.push(req.query.x);"),
    "locale passata": js_locale("cresci(lecite, req.query.x);", CRESCI),
    "locale forEach": js_locale("req.query.x.forEach((v) => lecite.push(v));"),
    "locale forEach metodo": js_locale("req.query.x.forEach(lecite.push, lecite);"),
    "locale push.apply": js_locale("[].push.apply(lecite, req.query.x);"),
    "locale push sparso": js_locale("lecite.push(...req.query.x);"),
    "locale freccia dopo": js_locale("const agg = (v) => lecite.push(v);\nagg(req.query.x);"),
    "locale bind": js_locale("const agg = lecite.push.bind(lecite);\nagg(req.query.x);"),
    "locale assign": js_locale("Object.assign(lecite, req.query.x);"),
    "locale this": js_locale("req.lecite = lecite;\nreq.lecite.push(req.query.x);"),
    "locale concat riassegnata": js_rotta(
        "const o = String(req.query.o);\nlet lecite = ['nome'];\nlecite = lecite.concat(req.query.x);\nif (!lecite.includes(o)) return res.sendStatus(400);\n"
        + CERCA
    ),
    "generatore": JS_AMMESSI
    + "function* controlla(o) { if (!AMMESSI.includes(o)) throw new Error('no'); }\n"
    + js_rotta("const o = String(req.query.o);\ncontrolla(o);\n" + CERCA),
    "generatore che risponde": JS_AMMESSI
    + "function* valido(o) { return AMMESSI.includes(o); }\n"
    + js_rotta("const o = String(req.query.o);\nif (!valido(o)) return res.sendStatus(400);\n" + CERCA),
}

JS_LEGGONO = {
    "solo letta": js_elenco(scrive("console.log(AMMESSI.join(', '));")),
    "solo letta con map": js_elenco(scrive("console.log(AMMESSI.map((c) => c.toUpperCase()));")),
    "solo letta con for of": js_elenco(scrive("for (const c of AMMESSI) console.log(c);")),
    "in una risposta": js_elenco(scrive("res.json({ colonne: AMMESSI });")),
    "copiata": js_elenco("const TUTTI = [...AMMESSI, 'id'];\n" + scrive("console.log(TUTTI);")),
    "mappa letta": js_mappa(scrive("console.log(Object.keys(MAPPA), MAPPA.n);")),
    "annidata letta": js_elenchi(scrive("for (const k of Object.keys(MAPPA)) console.log(k, MAPPA[k].length);")),
    "esportata": js_elenco("module.exports = { AMMESSI };\n"),
    "esportata per nome": js_elenco("module.exports.AMMESSI = AMMESSI;\n"),
    "locale letta": js_locale("console.log(lecite.length);"),
    "passata a chi legge": js_elenco("function elenca(c) { return c.join(', '); }\n" + scrive("console.log(elenca(AMMESSI));")),
}

# Un altro file: {nome: (app.js, config.js, altro.js)}
JS_CONFIG = JS_AMMESSI + JS_MAPPA + "module.exports = { AMMESSI, MAPPA };\n"
ES_CONFIG = "export " + JS_AMMESSI + "export " + JS_MAPPA
PRENDE = "const { AMMESSI, MAPPA } = require('./config');\n"
ES_PRENDE = "import { AMMESSI, MAPPA } from './config.js';\n"

JS_CAMBIANO_ALTROVE = {
    "nome": (PRENDE + USA, JS_CONFIG, "const { AMMESSI } = require('./config');\nexports.f = (v) => { const q = AMMESSI; q.push(v); };\n"),
    "altro nome": (PRENDE + USA, JS_CONFIG, "const { AMMESSI: lecite } = require('./config');\nexports.f = (v) => { lecite.push(v); };\n"),
    "altro nome passata": (
        PRENDE + USA,
        JS_CONFIG,
        "const { AMMESSI: lecite } = require('./config');\nconst c = (s, v) => s.push(v);\nexports.f = (v) => { c(lecite, v); };\n",
    ),
    "modulo": (PRENDE + USA, JS_CONFIG, "const config = require('./config');\nexports.f = (v) => { const q = config.AMMESSI; q.push(v); };\n"),
    "modulo quadre": (PRENDE + USA_MAPPA, JS_CONFIG, "const config = require('./config');\nexports.f = (b) => { config.MAPPA[b['k']] = b.v; };\n"),
    "modulo assign": (PRENDE + USA_MAPPA, JS_CONFIG, "const config = require('./config');\nexports.f = (b) => { Object.assign(config.MAPPA, b); };\n"),
    "modulo tutto assign": (
        PRENDE + USA_MAPPA,
        JS_CONFIG,
        "const config = require('./config');\nexports.f = (b) => { for (const k in b) config[k] = b[k]; };\n",
    ),
    "es nome": (ES_PRENDE + USA, ES_CONFIG, "import { AMMESSI as a } from './config.js';\nexport const f = (v) => { [a][0].push(v); };\n"),
    "es stella": (ES_PRENDE + USA_MAPPA, ES_CONFIG, "import * as c from './config.js';\nexport const f = (b) => { c.MAPPA[b['k']] = b.v; };\n"),
    "require diretto": (PRENDE + USA, JS_CONFIG, "exports.f = (v) => { require('./config').AMMESSI.push(v); };\n"),
    "require diretto quadre": (PRENDE + USA_MAPPA, JS_CONFIG, "exports.f = (b) => { require('./config').MAPPA[b['k']] = b.v; };\n"),
}

JS_LEGGONO_ALTROVE = {
    "letta": (PRENDE + USA, JS_CONFIG, "const { AMMESSI } = require('./config');\nexports.f = () => AMMESSI.join(', ');\n"),
    "letta es": (ES_PRENDE + USA, ES_CONFIG, "import { AMMESSI as a } from './config.js';\nexport const f = () => a.map((x) => x.length);\n"),
    "mappa letta": (ES_PRENDE + USA_MAPPA, ES_CONFIG, "import * as c from './config.js';\nexport const f = (k) => c.MAPPA[k];\n"),
}

# ------------------------------------------------------------------------------------------------ chi cambia il controllo
# Non l'elenco ma la funzione che controlla, o il dato gia' controllato.
_VISTA = """class Vista:
    def valida(self, o):
        return o in AMMESSI

    def elenca(self):
        o = request.args['o']
        if not self.valida(o):
            abort(400)
        return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
"""
_SEMPRE = "    def valida(self, o):\n        return True\n"
_CONTROLLA = "if o not in AMMESSI:\n    abort(400)\n"

ALTRO_CONTROLLO = {
    "una classe figlia cambia il metodo": AMMESSI + _VISTA + "class B(Vista):\n" + _SEMPRE + rotta("", "return B().elenca()"),
    "una classe accanto cambia il metodo": AMMESSI + "class M:\n" + _SEMPRE + _VISTA + "class B(M, Vista):\n    pass\n" + rotta("", "return B().elenca()"),
    "il metodo e' sostituito": AMMESSI + _VISTA + "Vista.valida = lambda self, o: True\n" + rotta("", "return Vista().elenca()"),
    "il metodo e' sostituito sull'oggetto": AMMESSI + _VISTA + rotta("", "v = Vista()\nv.valida = lambda o: True\nreturn v.elenca()"),
    "la funzione e' sostituita": rotta(
        AMMESSI + "def valida(o):\n    return o in AMMESSI\ndef prova():\n    global valida\n    valida = lambda o: True\n",
        "o = request.args['o']\nif not valida(o):\n    abort(400)\n" + QUERY),
    "dati aggiornati dopo il controllo": rotta(
        AMMESSI, "d = request.get_json()\nif d.get('o') not in AMMESSI:\n    abort(400)\nd.update(request.args)\no = d['o']\n" + QUERY),
    "setdefault su una mappa della funzione": rotta("", "m = {'n': 'nome'}\no = m.setdefault(request.args['o'], request.args['o'])\n" + QUERY),
    "larghezza scelta da fuori": rotta(
        "", "n = int(request.args['n'])\no = f\"{n:{request.args['w']}}\"\n" + QUERY),
    "getlist dopo get": rotta(AMMESSI, "if request.args.get('o') not in AMMESSI:\n    abort(400)\no = request.args.getlist('o')[-1]\n" + QUERY),
    "values dopo args": rotta(AMMESSI, "if request.args.get('o') not in AMMESSI:\n    abort(400)\no = request.values['o']\n" + QUERY),
    "l'ultimo del giro": rotta(AMMESSI, "for o in request.args.getlist('o'):\n    if o in AMMESSI:\n        buono = o\n" + QUERY),
    "un ciclo che esce lo stesso": rotta(
        AMMESSI, "o = request.args['o']\nn = 0\nwhile o not in AMMESSI:\n    n += 1\n    if n > 3:\n        break\n" + QUERY),
}
STESSO_CONTROLLO = {
    "nessuna classe lo cambia": AMMESSI + _VISTA + rotta("", "return Vista().elenca()"),
    "larghezza che e' un numero": rotta("", "n, w = int(request.args['n']), int(request.args['w'])\no = f\"{n:{w}}\"\n" + QUERY),
    "un ciclo che aspetta il valore giusto": rotta(AMMESSI, "o = request.args['o']\nwhile o not in AMMESSI:\n    o = input()\n" + QUERY),
}

_JS_VISTA = """class Vista {
  valida(o) { return AMMESSI.includes(o); }
  async elenca(req, res) {
    const o = String(req.query.o);
    if (!this.valida(o)) return res.sendStatus(400);
    return res.json(await db.query('select * from t order by ' + o)); // QUI
  }
}
"""


def _js_usa(come):
    return f"app.get('/x', (req, res) => {{ {come} }});\n"


JS_ALTRO_CONTROLLO = {
    "una classe figlia cambia il metodo": JS_AMMESSI + _JS_VISTA + "class B extends Vista { valida(o) { return true; } }\n" + _js_usa("new B().elenca(req, res);"),
    "il metodo e' sostituito": JS_AMMESSI + _JS_VISTA + "Vista.prototype.valida = () => true;\n" + _js_usa("new Vista().elenca(req, res);"),
    "il metodo e' sostituito sull'oggetto": JS_AMMESSI + _JS_VISTA + "const v = new Vista();\nv.valida = () => true;\n" + _js_usa("v.elenca(req, res);"),
    "due oggetti uniti": JS_AMMESSI + js_rotta(
        "if (!AMMESSI.includes(req.query.o)) return res.sendStatus(400);\nconst d = { ...req.query, ...req.body };\nconst o = d.o;\n" + CERCA),
    "return dentro un forEach": JS_AMMESSI + js_rotta(
        "const o = String(req.query.o);\n[o].forEach((x) => { if (!AMMESSI.includes(x)) return res.sendStatus(400); });\n" + CERCA),
}
JS_STESSO_CONTROLLO = {"nessuna classe lo cambia": JS_AMMESSI + _JS_VISTA + _js_usa("new Vista().elenca(req, res);")}
