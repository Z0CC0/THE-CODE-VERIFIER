"""Gruppo 7 (precisione): flow-js, il percorso dei dati in JavaScript/TypeScript (punto 3), e i framework che il
percorso dei dati riconosce come sicuri: Django, SQLAlchemy, Pydantic, FastAPI, Prisma (punto 8).

Gli alberi di flow-js li scrive @babel/parser. Per non scaricarlo nei collaudi sono salvati in flow_js_alberi.json
accanto a questo file; quando il lettore e' installato, un collaudo controlla che siano ancora quelli. Per rifarli
dopo aver cambiato un caso o flow-js.mjs:

    TCV_TOOLS_DIR=<cartella che contiene flow-js/node> python tests/test_g7flow.py
"""

import hashlib
import json
import sys
import textwrap
from pathlib import Path

import pytest

from tcv.context import build_context
from tcv.models import Category, ToolState
from tcv.runner import run, which
from tcv.tools import all_tools, flow_js
from tcv.tools.flow import analyze as analyze_py
from tcv.tools.flow import anchored_chars

ALBERI = Path(__file__).with_name("flow_js_alberi.json")

# ------------------------------------------------------------------ casi JavaScript/TypeScript
CASES: dict[str, dict[str, str]] = {
    "express": {
        "server.js": """
            const express = require("express");
            const { exec, execFile } = require("child_process");
            const fs = require("fs");
            const path = require("path");
            const { runCommand, readUser } = require("./lib/helpers");
            const app = express();

            app.get("/run", (req, res) => {
              const cmd = req.query.cmd;
              exec("ls " + cmd, (err, out) => res.send(out));
            });

            app.get("/safe", (req, res) => {
              execFile("ls", [req.query.dir], () => {});
              const n = parseInt(req.query.n, 10);
              exec("sleep " + n);
            });

            app.post("/chain", async (req, res) => {
              await runCommand(req.body.name);
              res.json(readUser(req.params.id));
            });

            app.get("/file", (req, res) => {
              const p = path.join(__dirname, "files", req.query.f);
              fs.readFile(p, () => {});
              res.sendFile(path.basename(req.query.g));
            });

            app.get("/redir", (req, res) => {
              res.redirect(req.query.next);
              res.redirect("/home?x=" + req.query.y);
            });

            app.get("/html", (req, res) => {
              res.send(`<h1>${req.query.name}</h1>`);
            });

            function handler(req, res) {
              eval(req.body.code);
            }
            app.post("/eval", handler);
        """,
        "lib/helpers.js": """
            const cp = require("child_process");
            const db = require("./db");

            function runCommand(name) {
              return wrap(name);
            }
            function wrap(x) {
              cp.execSync(`echo ${x}`);
            }
            function readUser(id) {
              return db.query("SELECT * FROM users WHERE id = " + id);
            }
            module.exports = { runCommand, readUser };
        """,
        "lib/db.js": """
            const mysql = require("mysql");
            const pool = mysql.createPool({});
            exports.query = function (sql) { return pool.query(sql); };
        """,
    },
    "next_prisma": {
        "app/api/x/route.ts": """
            import { NextRequest, NextResponse } from "next/server";
            import { PrismaClient } from "@prisma/client";
            const prisma = new PrismaClient();

            export async function GET(request: NextRequest) {
              const id = request.nextUrl.searchParams.get("id");
              const safe = await prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}`;
              const bad = await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE id = ${id}`);
              const ok = await prisma.$queryRawUnsafe("SELECT * FROM t WHERE id = $1", id);
              await prisma.$executeRawUnsafe("DELETE FROM t WHERE id = " + id);
              await prisma.$executeRaw`DELETE FROM t WHERE id = ${id}`;
              return NextResponse.redirect(id);
            }
        """,
    },
    "electron": {
        "main.cjs": """
            const { ipcMain, shell } = require("electron");
            const fs = require("node:fs/promises");
            ipcMain.handle("leggi", async (event, file) => {
              return fs.readFile(file, "utf8");
            });
            ipcMain.handle("apri", (_e, url) => {
              const u = new URL(url);
              if (u.protocol === "https:") shell.openExternal(url);
            });
            ipcMain.handle("apri2", (_e, url) => shell.openExternal(url));
            ipcMain.handle("apri3", (_e, url) => {
              if (!/^https:\\/\\//.test(url)) return;
              shell.openExternal(url);
            });
            function gestisci(canale, fn) {
              ipcMain.handle(canale, (evento, ...args) => fn(...args));
            }
            gestisci("cmd", (testo) => require("child_process").exec(testo));
        """,
    },
    "pagina": {
        "page.jsx": """
            export function Pagina() {
              const q = new URLSearchParams(location.search).get("q");
              document.getElementById("x").innerHTML = q;
              window.addEventListener("message", (e) => { document.body.innerHTML = e.data; });
              return <div dangerouslySetInnerHTML={{ __html: location.hash }} />;
            }
        """,
    },
    "esm_alias": {
        "tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}',
        "src/api.ts": """
            import express from "express";
            import { leggi, conta } from "@/lib/file";
            const app = express();
            app.get("/f", (req, res) => res.send(leggi(req.query.p as string)));
            app.get("/n", (req, res) => res.send(conta(Number(req.query.p))));
        """,
        "src/lib/file.ts": """
            import { readFileSync } from "node:fs";
            export function leggi(p: string) {
              return readFileSync(p, "utf8");
            }
            export function conta(n: number) {
              return readFileSync(`dati/${n}.txt`, "utf8");
            }
        """,
    },
    "locale_e_rete": {
        "cli.mjs": """
            import { exec, spawn } from "node:child_process";
            import axios from "axios";
            exec("git " + process.argv[2]);
            spawn(process.env.EDITOR, ["a.txt"]);
            spawn(process.env.EDITOR, ["a.txt"], { shell: true });
            const r = await axios.get("https://example.com/x");
            eval(r.data);
            const t = await (await fetch("https://example.com/y")).text();
            new Function(t)();
        """,
    },
}


def _sources(case: dict[str, str]) -> dict[str, str]:
    return {k: textwrap.dedent(v).lstrip("\n") for k, v in case.items()}


def _impronta(sources: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(sources, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _leggi_con_babel(root: Path, sources: dict[str, str], work: Path) -> dict[str, dict]:
    """Gli alberi scritti da flow-js.mjs con il @babel/parser installato."""
    files = [r for r in sources if r.endswith(flow_js.JS_EXT)]
    listing, out = work / "file.json", work / "alberi.jsonl"
    listing.write_text(json.dumps([[r, str(root / r)] for r in files]), encoding="utf-8")
    res = run([which("node") or "node", str(flow_js.SCRIPT), str(flow_js.parser_dir()), str(listing), str(out)])
    assert res.returncode == 0, res.stderr
    trees = {}
    for line in out.read_text(encoding="utf-8").splitlines():
        data = json.loads(line)
        assert not data.get("e"), data
        trees[data["p"]] = data
    return trees


def _scrivi(root: Path, sources: dict[str, str]) -> None:
    for rel, text in sources.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")


def _salvati() -> dict:
    return json.loads(ALBERI.read_text(encoding="utf-8"))


def js(name: str):
    """Risultati di flow-js su un caso, dagli alberi salvati: (tipo, file, riga, gravita')."""
    sources = _sources(CASES[name])
    saved = _salvati()[name]
    assert saved["impronta"] == _impronta(sources), \
        f"il caso {name} e' cambiato: rifare gli alberi (vedi l'inizio di questo file)"
    configs = {r: json.loads(t) for r, t in sources.items() if r.endswith("tsconfig.json")}
    found, an = flow_js.analyze(saved["alberi"], flow_js.Resolver(saved["alberi"], configs))
    return found, an


def short(found):
    return sorted((f.rule_id.removeprefix("external-to-"), f.path, f.line, f.severity.value) for f in found)


def _parser_ok() -> bool:
    return bool(which("node")) and flow_js.parser_version() is not None


# ------------------------------------------------------------------ flow-js: i casi
def test_flowjs_express_chains_across_files_and_skips_safe_calls():
    found, _ = js("express")
    assert short(found) == [
        ("code", "server.js", 40, "critical"),
        ("html", "server.js", 36, "high"),
        ("path", "server.js", 26, "high"),
        ("redirect", "server.js", 31, "medium"),
        ("shell", "lib/helpers.js", 8, "critical"),
        ("shell", "server.js", 10, "critical"),
        ("sql", "lib/db.js", 3, "high"),
    ]
    # execFile con una lista, parseInt, basename e un indirizzo che comincia con "/" non sono segnalati
    sql = next(f for f in found if f.rule_id == "external-to-sql")
    assert sql.trace[0][:2] == ["server.js", 21] and sql.trace[0][2].startswith("entra: ")
    assert sql.trace[-1] == ["lib/db.js", 3, "usati qui"]
    assert any("readUser()" in s[2] for s in sql.trace) and any("query()" in s[2] for s in sql.trace)
    assert sql.cwe == ["CWE-89"] and sql.category is Category.SECURITY and sql.tool == "flow-js"
    assert sql.confidence == "medium"
    shell = next(f for f in found if f.path == "lib/helpers.js")
    assert [s[2] for s in shell.trace[1:-1]] == ["passa a runCommand()", "passa a wrap()"]


def test_flowjs_prisma_tagged_queries_are_safe_unsafe_ones_are_not():
    found, _ = js("next_prisma")
    assert short(found) == [
        ("redirect", "app/api/x/route.ts", 12, "medium"),
        ("sql", "app/api/x/route.ts", 8, "high"),
        ("sql", "app/api/x/route.ts", 10, "high"),
    ]
    assert "nextUrl" in found[0].message or "richiesta" in found[0].message


def test_flowjs_electron_ipc_with_and_without_checks():
    found, _ = js("electron")
    assert short(found) == [
        ("external", "main.cjs", 10, "high"),
        ("path", "main.cjs", 4, "medium"),
        ("shell", "main.cjs", 18, "high"),
    ]
    via = next(f for f in found if f.rule_id == "external-to-shell")
    assert any("funzione ricevuta" in s[2] for s in via.trace)


def test_flowjs_page_address_and_messages_reach_html():
    found, _ = js("pagina")
    assert short(found) == [
        ("html", "page.jsx", 3, "high"),
        ("html", "page.jsx", 4, "high"),
        ("html", "page.jsx", 5, "high"),
    ]


def test_flowjs_follows_tsconfig_aliases_and_numbers_are_safe():
    found, _ = js("esm_alias")
    assert short(found) == [("path", "src/lib/file.ts", 3, "high")]
    assert found[0].trace[0][0] == "src/api.ts"


def test_flowjs_command_line_and_network_origins():
    found, _ = js("locale_e_rete")
    assert short(found) == [
        ("code", "cli.mjs", 7, "high"),
        ("code", "cli.mjs", 9, "high"),
        ("shell", "cli.mjs", 3, "medium"),
        ("shell", "cli.mjs", 5, "medium"),
    ]


def test_flowjs_saved_trees_match_the_parser(tmp_path, strumenti_veri):
    """Con @babel/parser installato: gli alberi salvati sono quelli che il lettore scrive oggi."""
    if not _parser_ok():
        pytest.skip("Node.js o @babel/parser non installati (tcv setup --only flow-js)")
    saved = _salvati()
    for name, case in CASES.items():
        sources = _sources(case)
        root, work = tmp_path / name / "p", tmp_path / name / "w"
        _scrivi(root, sources)
        work.mkdir(parents=True)
        assert _leggi_con_babel(root, sources, work) == saved[name]["alberi"], \
            f"alberi di {name} vecchi: rifarli (vedi l'inizio di questo file)"


def test_flowjs_real_scan(tmp_path, strumenti_veri):
    """Con @babel/parser installato: lo strumento intero, dalla lettura dei file al risultato."""
    if not _parser_ok():
        pytest.skip("Node.js o @babel/parser non installati (tcv setup --only flow-js)")
    from tcv.config import Config
    root = tmp_path / "p"
    _scrivi(root, _sources(CASES["express"]))
    (root / "dist").mkdir()
    (root / "dist" / "app.min.js").write_text("eval(location.hash)", encoding="utf-8")
    tool = next(t for t in all_tools() if t.name == "flow-js")
    run = tool.execute(build_context(root), Config(), tmp_path / "w")
    assert run.state is ToolState.OK, run.detail
    assert len(run.findings) == 7 and "funzioni in 3 file" in run.detail
    assert run.version and run.version.startswith("@babel/parser 7.")


# ------------------------------------------------------------------ flow-js: lo strumento
def test_flowjs_is_registered_and_installed_like_eslint():
    from tcv.setup import NPM_APARTE, PACKAGES
    tool = next(t for t in all_tools() if t.name == "flow-js")
    assert tool.builtin is False and tool.cacheable and tool.executables == ("node",)
    spec = PACKAGES["flow-js"][NPM_APARTE]
    assert spec.startswith("@babel/parser@7.") and spec.count(".") == 2  # versione fissata
    assert flow_js.SCRIPT.is_file() and flow_js.SCRIPT.name == "flow-js.mjs"


def test_flowjs_missing_node_or_parser_has_a_clear_reason(monkeypatch, tmp_path):
    tool = flow_js.FlowJS()
    monkeypatch.setattr(flow_js, "which", lambda name: None)
    state, why = tool.availability()
    assert state is ToolState.MISSING and "Node.js" in why and "tcv setup --only flow-js" in why
    monkeypatch.setattr(flow_js, "which", lambda name: "node")
    monkeypatch.setattr(flow_js, "parser_dir", lambda: tmp_path)  # cartella senza il lettore
    state, why = tool.availability()
    assert state is ToolState.MISSING and "@babel/parser" in why
    assert tool.version("node") is None


def test_flowjs_reads_the_parser_version(monkeypatch, tmp_path):
    pkg = tmp_path / "node_modules" / "@babel" / "parser"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"version": "7.29.21"}', encoding="utf-8")
    monkeypatch.setattr(flow_js, "parser_dir", lambda: tmp_path)
    monkeypatch.setattr(flow_js, "which", lambda name: "node")
    assert flow_js.FlowJS().availability()[0] is ToolState.OK
    assert flow_js.FlowJS().version("node") == "@babel/parser 7.29.21"


def test_flowjs_skips_minified_declarations_and_dependencies(tmp_path):
    files = {"a.js": "x()\n", "b.d.ts": "declare const x: number;\n", "c.min.js": "x()\n",
             "node_modules/p/i.js": "x()\n", "big.js": "x" * 6000 + "\n", "d.ts": "export {}\n"}
    _scrivi(tmp_path, files)
    chosen, skipped = flow_js.select_files(build_context(tmp_path))
    assert sorted(chosen) == ["a.js", "d.ts"] and skipped == ["big.js"]


def test_flowjs_resolver_finds_relative_ts_and_alias_files():
    res = flow_js.Resolver(["src/a.ts", "src/lib/b.ts", "src/lib/index.js", "web/c.tsx"],
                           {"tsconfig.json": {"compilerOptions": {"baseUrl": "src", "paths": {"@w/*": ["../web/*"]}}}})
    assert res.resolve("./lib/b.js", "src/a.ts") == "src/lib/b.ts"
    assert res.resolve("./lib", "src/a.ts") == "src/lib/index.js"
    assert res.resolve("@w/c", "src/a.ts") == "web/c.tsx"
    assert res.resolve("lib/b", "src/a.ts") == "src/lib/b.ts"  # baseUrl
    assert res.resolve("react", "src/a.ts") is None


def test_anchored_regex_characters():
    assert anchored_chars(r"^[0-9a-f]{64}$") == "0123456789abcdef"
    assert anchored_chars(r"\A\d+\Z") == "0123456789"
    for loose in (r"^.+$", r"^a|b$", r"^[^/]+$", r"[a-z]+", r"^\S+$"):
        assert anchored_chars(loose) is None, loose


# ------------------------------------------------------------------ Python: i framework
def py(text: str, path: str = "app.py"):
    found, _ = analyze_py({path: textwrap.dedent(text)})
    return sorted((f.rule_id.removeprefix("external-to-"), f.line) for f in found)


def test_django_orm_raw_with_params_and_extra_params_are_safe():
    assert py("""
        from .models import User
        def vista(request):
            name = request.GET["name"]
            u = User.objects.filter(name=name).first()
            User.objects.raw("SELECT * FROM u WHERE name = %s", [name])
            User.objects.extra(where=["name = %s"], params=[name])
            open(u.path)
            open(User.objects.get(pk=name).path)
    """) == []


def test_django_raw_extra_and_rawsql_with_text_are_dangerous():
    assert py("""
        from django.db.models.expressions import RawSQL
        from .models import User
        def vista(request):
            name = request.GET["name"]
            User.objects.raw(f"SELECT * FROM u WHERE name = '{name}'")
            User.objects.extra(where=[f"name = '{name}'"])
            User.objects.extra(select={"x": "SELECT " + name})
            User.objects.annotate(x=RawSQL("SELECT " + name, []))
    """) == [("sql", 6), ("sql", 7), ("sql", 8), ("sql", 9)]


def test_sqlalchemy_select_orm_and_bound_text_are_safe():
    assert py("""
        from flask import request
        from sqlalchemy import select, text
        def vista(session):
            name = request.args["name"]
            session.execute(select(User).where(User.name == name).filter_by(name=name))
            session.execute(text("SELECT * FROM u WHERE name = :n"), {"n": name})
            session.execute(text("SELECT * FROM u WHERE name = :n").bindparams(n=name))
            rows = session.query(User).filter_by(name=name).all()
            session.execute(text("SELECT * FROM " + rows[0].table))
    """) == []


def test_sqlalchemy_text_with_formatted_sql_is_dangerous():
    assert py("""
        from flask import request
        from sqlalchemy import select, text, literal_column
        def vista(session, db):
            name = request.args["name"]
            session.execute(text(f"SELECT * FROM u WHERE name = '{name}'"))
            session.execute(select(User).where(text("name = '" + name + "'")))
            session.execute(select(literal_column(name)))
            db.query("SELECT * FROM u WHERE name = '" + name + "'")
    """) == [("sql", 6), ("sql", 7), ("sql", 8), ("sql", 9)]


PYDANTIC = """
    import os, re
    from typing import Annotated, Literal, Optional
    from uuid import UUID
    from pydantic import BaseModel, EmailStr, Field, constr, field_validator
    from fastapi import Depends, FastAPI, Query
    app = FastAPI()

    class Ordine(BaseModel):
        id: int
        codice: UUID
        stato: Literal["a", "b"]
        sigla: constr(pattern=r"^[a-z0-9_-]+$")
        nota: Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
        nome: Optional[str] = None
        email: EmailStr
        slug: str
        libero: str

        @field_validator("slug")
        @classmethod
        def solo_lettere(cls, v):
            if not re.fullmatch(r"[a-z]+", v):
                raise ValueError("no")
            return v

        @field_validator("libero")
        @classmethod
        def pulito(cls, v):
            return v.strip()

    class Riga(BaseModel):
        ordine: Ordine
"""


def test_pydantic_typed_and_validated_fields_are_safe():
    assert py(PYDANTIC + """
    @app.post("/ordine")
    def crea(o: Ordine, r: Riga):
        os.system("echo " + str(o.id))
        os.system("echo " + str(o.codice))
        os.system("echo " + o.stato)
        os.system("echo " + o.sigla)
        os.system("echo " + o.nota)
        os.system("echo " + o.slug)
        os.system("echo " + r.ordine.sigla)
    """) == []


def test_pydantic_free_text_optional_and_email_stay_dangerous():
    # EmailStr: email-validator accetta / ' | $ nella parte locale ("/etc/x@a.it" e' un indirizzo valido)
    assert py(PYDANTIC + """
    @app.post("/ordine")
    def crea(o: Ordine, r: Riga):
        os.system("echo " + o.nome)
        os.system("echo " + o.email)
        os.system("echo " + o.libero)
        os.system("echo " + r.ordine.nome)
    """) == [("shell", 37), ("shell", 38), ("shell", 39), ("shell", 40)]


def test_pydantic_model_validate_checks_raw_data():
    assert py(PYDANTIC + """
    from flask import request
    def vista():
        o = Ordine.model_validate(request.json)
        os.system("echo " + o.sigla)
        os.system("echo " + o.nome)
        p = Ordine.model_construct(**request.json)
        os.system("echo " + p.sigla)
        q = Ordine(**request.json)
        os.system("echo " + q.sigla)
    """) == [("shell", 39), ("shell", 41)]


def test_fastapi_query_body_are_request_data_depends_is_not():
    assert py("""
        import os
        from typing import Annotated
        from fastapi import Body, Depends, FastAPI, Query
        app = FastAPI()
        def cartella():
            return "/srv"
        @app.get("/x")
        def x(q: str = Query(None), n: str = Query(pattern=r"^[0-9]+$"), corpo: dict = Body(...),
              d: str = Depends(cartella), a: Annotated[str, Depends(cartella)] = "", k: int = Query(0)):
            os.system("echo " + q)
            os.system("echo " + n)
            os.system("echo " + corpo["cmd"])
            os.system("echo " + d)
            os.system("echo " + a)
            os.system("echo " + str(k))
    """) == [("shell", 11), ("shell", 13)]


def test_dict_keys_written_in_the_code_are_followed_one_by_one():
    assert py("""
        import subprocess
        from flask import request
        def lancia(stato):
            subprocess.run("echo " + stato["log"], shell=True)
        def vista():
            nome = request.args["nome"]
            lancia({"log": "registro.txt", "nome": nome})
            s = {"log": "a.txt"}
            s["nome"] = nome
            lancia(s)
            lancia({"log": nome})
    """) == [("shell", 5)]


# ------------------------------------------------------------------ regole di opengrep
SQLA_OPENGREP = {
    "sicuro.py": (
        "from sqlalchemy import select, text\n\n\n"
        "def vista(session):\n"
        "    name = input()\n"
        "    session.execute(select(User).where(User.name == name).filter_by(name=name))\n"
        "    session.execute(text(\"SELECT * FROM u WHERE name = :n\"), {\"n\": name})\n"
        "    session.execute(text(\"SELECT * FROM u WHERE name = :n\").bindparams(n=name))\n"
    ),
    "pericoloso.py": (
        "from sqlalchemy import select, text, literal_column\n\n\n"
        "def vista(session, cursor):\n"
        "    name = input()\n"
        "    session.execute(text(f\"SELECT * FROM u WHERE name = '{name}'\"))\n"
        "    session.execute(select(User).where(text(f\"name = '{name}'\")))\n"
        "    session.execute(select(literal_column(name)))\n"
        "    User.objects.raw(f\"SELECT * FROM u WHERE name = '{name}'\")\n"
        "    cursor.execute(\"SELECT * FROM u WHERE name = '\" + name + \"'\")\n"
    ),
}


def test_real_opengrep_sqlalchemy_rules(tmp_path, strumenti_veri):
    """Con opengrep installato: select()/bindparams non sono segnalati, text() e raw() composti si'."""
    from tcv.config import Config
    from tcv.tools.semgrep import BUNDLED_RULES
    tool = next(t for t in all_tools() if t.name == "opengrep")
    if tool.availability()[0] is not ToolState.OK or "opengrep" not in Path(tool.executable() or "").name:
        pytest.skip("opengrep non installato")
    root = tmp_path / "p"
    _scrivi(root, SQLA_OPENGREP)
    run = tool.execute(build_context(root), Config(semgrep_config=[str(BUNDLED_RULES)], bundled_rules=False),
                       tmp_path / "w")
    assert run.state is ToolState.OK, run.detail
    hits = sorted((f.path, f.line) for f in run.findings if f.rule_id == "tcv-python-external-to-sql-text")
    assert hits == [("pericoloso.py", n) for n in (6, 7, 8, 9, 10)], hits


# ------------------------------------------------------------------ rifare gli alberi salvati
def _rifai_alberi() -> None:
    import tempfile
    if not _parser_ok():
        sys.exit("serve Node.js e @babel/parser: TCV_TOOLS_DIR=<cartella con flow-js/node>")
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, case in CASES.items():
            sources = _sources(case)
            root, work = Path(tmp) / name / "p", Path(tmp) / name / "w"
            _scrivi(root, sources)
            work.mkdir(parents=True)
            out[name] = {"impronta": _impronta(sources), "alberi": _leggi_con_babel(root, sources, work)}
    ALBERI.write_text("{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(v, separators=(',', ':'))}"
                                          for k, v in out.items()) + "\n}\n", encoding="utf-8")
    print(f"scritti {ALBERI} ({ALBERI.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    _rifai_alberi()
