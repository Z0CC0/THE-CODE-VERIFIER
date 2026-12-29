import json
import textwrap

import pytest

from tcv.cli import main
from tcv.models import Severity
from tcv.tools.flow import analyze


def run(**files):
    """{"a_b": code} -> findings of a project with a/b.py."""
    found, _ = analyze({k.replace("__init", "/__init__").replace("__", "/") + ".py": textwrap.dedent(v)
                        for k, v in files.items()})
    return [(f.rule_id.removeprefix("external-to-"), f.path, f.line, f.severity.value) for f in found]


def test_through_functions_classes_and_files():
    files = {
        "app/web.py": """
            from flask import Flask, request
            from app.core import Service
            app = Flask(__name__)

            @app.get("/x")
            def x():
                s = Service(request.args["dir"])
                return s.go()
        """,
        "app/core/__init__.py": "from .service import Service\n",
        "app/core/service.py": """
            from .shell import launch

            class Base:
                def go(self):
                    return self.step()

            class Service(Base):
                def __init__(self, folder):
                    self.folder = folder

                def step(self):
                    return launch("ls " + self.folder)
        """,
        "app/core/shell.py": """
            import subprocess as sp

            def launch(command, *, check=True):
                return sp.run(command, shell=True, check=check)
        """,
    }
    found, _ = analyze({k: textwrap.dedent(v) for k, v in files.items()})
    assert [(f.rule_id, f.path, f.line, f.severity) for f in found] == [
        ("external-to-shell", "app/core/shell.py", 5, Severity.CRITICAL)]
    assert [(p, line) for p, line, _ in found[0].trace] == [
        ("app/web.py", 8), ("app/web.py", 8), ("app/core/service.py", 13), ("app/core/shell.py", 5)]


@pytest.mark.parametrize("code,kind,severity", [
    ("import os\nos.system('ping ' + input())", "shell", "medium"),
    ("import os, sys\nos.popen(f'ls {sys.argv[1]}')", "shell", "medium"),
    ("import subprocess\nsubprocess.run(['bash', '-c', input()])", "shell", "medium"),
    ("import requests\neval(requests.get('https://a.b/c', timeout=5).text)", "code", "high"),
    ("import pickle, requests\npickle.loads(requests.get('https://a.b/c').content)", "deserialization", "high"),
    ("import yaml\nyaml.load(input())", "deserialization", "medium"),
    ("def on_message(update, context):\n    open('data/' + update.message.text)", "path", "high"),
    ("from pathlib import Path\ndef f(update):\n    p = Path('d') / update.message.text\n    p.read_text()", "path", "high"),
    ("import requests\ndef f(update):\n    requests.get(update.message.text)", "url", "medium"),
    ("cur = db()\nname = input()\ncur.execute(f\"select * from t where n = '{name}'\")", "sql", "medium"),
    ("cur = db()\nq = 'select * from t where n = %s' % input()\ncur.execute(q)", "sql", "medium"),
    ("import os\ndef f(update):\n    parts = []\n    for w in update.message.text.split():\n        parts.append(w)\n"
     "    os.system(' '.join(parts))", "shell", "critical"),
    ("import os\ndef f(update):\n    try:\n        x = update.message.text\n    except KeyError:\n        x = ''\n    os.system(x)",
     "shell", "critical"),
    ("import os\ndef outer(update):\n    def inner(c):\n        os.system(c)\n    inner(update.message.text)", "shell", "critical"),
])
def test_found(code, kind, severity):
    assert [(k, s) for k, _, _, s in run(a=code)] == [(kind, severity)]


@pytest.mark.parametrize("code", [
    "import os\nos.system('ls ' + str(int(input())))",
    "import os, shlex\nos.system('ls ' + shlex.quote(input()))",
    "import subprocess\nsubprocess.run(['ls', input()])",
    "import subprocess\nsubprocess.run('ls ' + 'x', shell=True)",
    "import sys\nopen(sys.argv[1])",  # opening the file the user asks for is normal
    "cur = db()\ncur.execute('select * from t where n = ?', (input(),))",
    "import yaml\nyaml.load(input(), Loader=yaml.SafeLoader)",
    "import requests\ndef f(update):\n    requests.get(f'https://api.x.it/u/{update.message.text}')",
    "import os\ndef f(update):\n    open(os.path.basename(update.message.text))",
    "import os\nx = input()\nif x not in ('a', 'b'):\n    raise ValueError(x)\nos.system(x)",
    "import os\nx = input()\nif x.isalnum():\n    os.system(x)",
    "import os\nx = input()\nif not x.isalnum() or len(x) > 9:\n    quit()\nos.system(x)",
    "import os\nx = input()\nx = 'ls'\nos.system(x)",
    "from flask import Flask\napp = Flask('x')\n@app.get('/a/<int:n>')\ndef f(n):\n    open(f'd/{n}')",
    "@app.get('/a')\ndef f(n: int, db=Depends(get)):\n    open(f'd/{n}')\n    open(db)",
    "import os\ndef f(update):\n    os.system(COMMANDS.get(update.message.text, 'ls'))",
    "order.execute(input())",
])
def test_not_reported(code):
    assert run(a=code) == []


def test_values_are_not_confused_with_what_is_near_them():
    # Patterns taken from a real project: the text of the query is built from
    # constants, the external values travel next to it.
    assert run(db="""
        class Store:
            ORDER = {"name": "t.name"}

            def query(self, symbol, order, ids):
                where, values = ["1=1"], []

                def add(sql, v):
                    where.append(sql)
                    values.append(v)

                add("symbol = ?", symbol)
                where.append(f"id in ({', '.join('?' * len(ids))})")
                return f"select * from t where {' and '.join(where)} order by {self.ORDER.get(order)}", values

            def rows(self, symbol, order, ids):
                q, values = self.query(symbol, order, ids)
                pair = self.query(symbol, order, ids)
                self.cx.execute(pair[0], tuple(pair[1]))
                return self.cx.execute(q, values)

            def search(self, symbol, frame):
                where, values = ["1=1"], []
                for col, v in (("symbol", symbol), ("frame", frame)):
                    if v:
                        where.append(f"{col}=?")
                        values.append(v)
                fields = {"symbol": symbol, **{"frame": frame}}
                fields.update(extra=symbol)
                sets = ", ".join(f"{k}=?" for k in fields)
                also = ", ".join(f"{k}=?" for k, v in fields.items() if v)
                self.cx.execute(f"update t set {sets}, {also} where 1=1", tuple(fields.values()))
                return self.cx.execute("select * from t where " + " and ".join(where), values)
    """, web="""
        from db import Store

        @app.get("/rows")
        def rows(symbol: str, order: str, ids: str):
            s = Store()
            s.search(symbol, order)
            return s.rows(symbol, order, ids.split(","))
    """) == []
    # ... but a key that comes from outside is part of the text
    assert run(a="""
        def f(request, cur):
            fields = request.json
            sets = ", ".join(f"{k}=?" for k in fields)
            cur.execute(f"update t set {sets} where id=1", list(fields.values()))
    """) == [("sql", "a.py", 5, "high")]


def test_recursion_and_cycles_terminate():
    assert run(a="""
        import os
        from b import g

        def f(x, n=3):
            return g(x, n - 1) if n else x

        os.system(f(input()))
    """, b="""
        import a

        def g(x, n):
            return a.f(x, n)
    """) == [("shell", "a.py", 8, "medium")]


def test_reports_show_the_path(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.py").write_text("import os\n\n\ndef go(c):\n    os.system(c)\n\n\ngo(input())\n", encoding="utf-8")
    (root / "rotto.py").write_text("def (", encoding="utf-8")
    out = tmp_path / "r"
    main(["scan", str(root), "--only", "flow", "--out", str(out), "--quiet", "--no-history", "--format",
          "json,html,sarif,review"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert "rotto.py" in next(t for t in data["tools"] if t["name"] == "flow")["detail"]
    assert [s[:2] for s in data["findings"][0]["trace"]] == [["a.py", 8], ["a.py", 8], ["a.py", 5]]
    sarif = json.loads(next(out.glob("*.sarif")).read_text(encoding="utf-8"))
    flow = sarif["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [x["location"]["physicalLocation"]["region"]["startLine"] for x in flow] == [8, 8, 5]
    assert "percorso dei dati" in (out / "report.html").read_text(encoding="utf-8")
    assert "passa a go()" in (out / "review.md").read_text(encoding="utf-8")


WEB = "from flask import request\nimport re, os, string, sqlite3\nSAFE = '_-'\nLOOSE = '_-/.'\nx = request.args['x']\n"


@pytest.mark.parametrize("clean", [
    "''.join(c if (c.isalnum() or c in '_-') else '_' for c in x)[:56] + '.txt'",
    "''.join('_' if not (c.isalnum() or c in SAFE) else c for c in x)",
    "''.join('_' if not c.isalnum() and c not in '_-' else c for c in x)",
    "''.join(c for c in x if c.isalnum() or c == '_' or c in ('-', '.'))",
    "''.join(c for c in x if c in string.ascii_letters + string.digits + '_')",
    "re.sub(r'[^\\w-]', '_', x)",
    "re.sub(r'\\W+', '', x)",
])
def test_cleaning_one_character_at_a_time(clean):
    assert run(a=WEB + f"open({clean})\n") == []


@pytest.mark.parametrize("dirty", [
    "''.join(c if (c.isalnum() or c in './') else '_' for c in x)",
    "''.join(c if (c.isalnum() or c in LOOSE) else '_' for c in x)",
    "''.join(c if (c.isalnum() or c == '/') else '_' for c in x)",
    "''.join(c if (c.isalnum() or c in ('/', '.')) else '_' for c in x)",
    "''.join(c if (c.isalnum() or True) else '_' for c in x)",
    "''.join(c for c in x if c in string.printable)",
    "''.join('_' if c.isalnum() or c in '_-' else c for c in x)",
    "re.sub(r'[^\\w/.]', '_', x)",
    "re.sub(r'[^\\w]', '/', x)",
    "re.sub(r'\\.\\./', '', x)",
    "re.sub(r'[ab]c', '', x)",
])
def test_cleaning_that_lets_paths_through(dirty):
    assert [k for k, *_ in run(a=WEB + f"open({dirty})\n")] == ["path"]


def test_cleaning_depends_on_the_operation():
    # a dash is harmless in a file name, but "--" starts a comment in SQL
    code = WEB + "n = re.sub(r'[^\\w-]', '', x)\nopen(n)\nos.system('ls ' + n)\ncur.execute('select a from t where b=' + n)\n"
    assert [k for k, *_ in run(a=code)] == ["sql"]


COMMONPATH = """
import os
from flask import Flask, abort, request
app = Flask(__name__)
BASE = '/srv/dati'

@app.get('/f')
def f():
    p = {calcolo}
    if {controllo}:
        abort(403)
    return open(p).read()
"""


@pytest.mark.parametrize("calcolo,controllo,trovati", [
    ("os.path.realpath(os.path.join(BASE, request.args['n']))", "os.path.commonpath([BASE, p]) != BASE", 0),
    ("os.path.abspath(os.path.join(BASE, request.args['n']))", "BASE != os.path.commonpath((p, BASE))", 0),
    ("os.path.join(BASE, request.args['n'])", "os.path.commonpath([BASE, os.path.realpath(p)]) != BASE", 0),
    # con un ".." ancora dentro il confronto passa: non basta
    ("os.path.join(BASE, request.args['n'])", "os.path.commonpath([BASE, p]) != BASE", 1),
    # il ramo sbagliato, un confronto lettera per lettera, un'altra cartella
    ("os.path.realpath(os.path.join(BASE, request.args['n']))", "os.path.commonpath([BASE, p]) == BASE", 1),
    ("os.path.realpath(os.path.join(BASE, request.args['n']))", "os.path.commonprefix([BASE, p]) != BASE", 1),
    ("os.path.realpath(os.path.join(BASE, request.args['n']))", "os.path.commonpath([BASE, p]) != '/'", 1),
])
def test_commonpath_checks_a_path_only_when_resolved(calcolo, controllo, trovati):
    codice = COMMONPATH.replace("{calcolo}", calcolo).replace("{controllo}", controllo)
    assert len(run(app=codice)) == trovati


COMANDO = """
import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.get('/x')
def x():
    subprocess.run(request.args['c'], shell=True)
    return ''
"""
SUO = "def run(*a, **k):\n    return 0\n"


@pytest.mark.parametrize("files,trovati", [
    # pkg/utils/subprocess.py is `pkg.utils.subprocess`: `import subprocess` still means Python's own
    ({"pkg/__init__.py": "", "pkg/utils/__init__.py": "", "pkg/utils/subprocess.py": SUO, "pkg/web.py": COMANDO}, 1),
    ({"pkg/__init__.py": "", "pkg/subprocess.py": SUO, "pkg/web.py": COMANDO}, 1),
    # next to a script, or in the root of the project, the local file wins
    ({"script/subprocess.py": SUO, "script/web.py": COMANDO}, 0),
    ({"subprocess.py": SUO, "web.py": COMANDO}, 0),
])
def test_a_project_file_named_like_a_standard_module(files, trovati):
    assert len(analyze(files)[0]) == trovati
