"""Regole di sicurezza della 1.2.0: chi puo' fare che cosa, segreti che si indovinano, server locali, Electron.

Per ogni regola almeno un caso che deve scattare e i casi simili che non devono. I progetti sono finti.
"""

import ast
import json
from pathlib import Path

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.models import Severity
from tcv.tools import accessi, builtin_tools, indovinabili, locali
from tcv.tools.sorgente import CodiceJs, js_senza_commenti


def _scrivi(root: Path, files: dict[str, str]) -> None:
    for rel, testo in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(testo, encoding="utf-8", newline="")


def _lancia(nome: str, root: Path, files: dict[str, str]):
    _scrivi(root, files)
    tool = next(t for t in builtin_tools() if t.name == nome)
    ctx = build_context(root)
    ok, motivo = tool.applicable(ctx)
    assert ok, motivo
    return tool.scan("", ctx, Config(), root / ".lavoro")[0]


def _righe(nome: str, root: Path, files: dict[str, str], regola: str) -> list[tuple[str, int]]:
    return sorted((f.path, f.line) for f in _lancia(nome, root, files) if f.rule_id == regola)


def _uno(nome: str, root: Path, files: dict[str, str], regola: str):
    trovati = [f for f in _lancia(nome, root, files) if f.rule_id == regola]
    assert len(trovati) == 1, trovati
    return trovati[0]


# ------------------------------------------------------------------ la forma di un file JavaScript
def test_funzioni_di_un_file_javascript():
    js = CodiceJs(js_senza_commenti("""
        function uno(a) { return ")}"; }
        const due = async (b, c) => { if (b) { return 1; } };
        const tre = x => x + 1;
        class K { async quattro(d) { return /[{(]/.test(d); } }
        app.post("/x", guard, async (req, res) => { res.json(1); });
        const cinque = avvolgi(async (e) => { e(); });
    """))
    assert [f.nome for f in js.funzioni] == ["uno", "due", "tre", "quattro", "", "cinque"]
    assert js.corpo(js.per_nome()["tre"]) == "x + 1"
    assert js.corpo(js.per_nome()["uno"]) == '{ return ")}"; }'
    dentro = js.attorno(js.codice.index("return 1"))
    assert [f.nome for f in dentro] == ["due"]


# ------------------------------------------------------------------ 1. segreto con un valore di riserva
@pytest.mark.parametrize("riga", [
    'const S = process.env.JWT_SECRET || "dev";',
    'const S = process.env["SESSION_SECRET"] ?? "cambiami";',
    "app.use(session({ secret: process.env.CHIAVE || 'gatto' }));",
    'const { COOKIE_SECRET = "abc" } = process.env;',
    'const RISERVA = "abc"; const k = process.env.ENCRYPTION_KEY || RISERVA;',
    'const t = jwt.sign(dati, process.env.FIRMA || "x1");',
    'const schema = z.object({ AUTH_SECRET: z.string().min(1).default("abc") }).parse(process.env);',
    'const p = process.env.ADMIN_PASSWORD || "admin";',
])
def test_segreto_con_riserva_javascript(tmp_path, riga):
    f = _uno("crittografia", tmp_path, {"src/a.js": riga + "\n"}, "cripto-segreto-riserva")
    assert f.severity is Severity.MEDIUM and f.line == 1


@pytest.mark.parametrize("riga", [
    'const S = process.env.JWT_SECRET || "";',
    'const S = process.env.JWT_SECRET;',
    'const n = process.env.SECRET_NAME || "app/chiave";',
    'const e = process.env.JWT_EXPIRES || "7d"; const a = process.env.JWT_SECRET_ALG || "HS256";',
    'const k = process.env.OPENAI_API_KEY || "manca"; const c = process.env.GOOGLE_CLIENT_SECRET || "manca";',
    'const p = process.env.NEXT_PUBLIC_SECRET || "visibile";',
    'const S = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");',
    'const S = process.env.JWT_SECRET || "dev";\nif (produzione && S === "dev") { throw new Error("manca JWT_SECRET"); }',
    'if (!process.env.JWT_SECRET) { console.error("manca"); process.exit(1); }\nconst S = process.env.JWT_SECRET || "dev";',
    'let S = process.env.JWT_SECRET;\nif (process.env.NODE_ENV !== "production") {\n  S = process.env.JWT_SECRET || "dev";\n}',
    'const f = process.env.JWT_SECRET_FILE || "/run/secrets/jwt"; const g = process.env.SESSION_SECRET || "/run/secrets/s";',
])
def test_segreto_con_riserva_javascript_casi_buoni(tmp_path, riga):
    assert _righe("crittografia", tmp_path, {"src/a.js": riga + "\n"}, "cripto-segreto-riserva") == []


@pytest.mark.parametrize("riga", [
    'app.secret_key = os.environ.get("SECRET_KEY", "dev")',
    'JWT_SECRET = os.getenv("JWT_SECRET", default="abc")',
    'SECRET_KEY = os.getenv("SECRET_KEY") or "abc"',
    'app.secret_key = os.environ.get("CHIAVE", "dev")',
    'ADMIN = os.environ.get("ADMIN_PASSWORD", "admin")',
    'SECRET_KEY = config("SECRET_KEY", default="insicura")',
    'class Impostazioni(BaseSettings):\n    jwt_secret: str = "abc"',
])
def test_segreto_con_riserva_python(tmp_path, riga):
    f = _uno("crittografia", tmp_path, {"app.py": "import os\nfrom decouple import config\n" + riga + "\n"}, "cripto-segreto-riserva")
    assert f.severity is Severity.MEDIUM


@pytest.mark.parametrize("riga", [
    'S = os.environ.get("SECRET_KEY", "")',
    'S = os.environ.get("SECRET_KEY")',
    'S = os.environ["SECRET_KEY"]',
    'T = os.environ.get("TOKEN_TTL", "3600")\nN = os.environ.get("SECRET_NAME", "app")',
    'T = os.environ.get("GITHUB_TOKEN", "nessuno")\nK = os.environ.get("AWS_SECRET_ACCESS_KEY", "test")',
    'S = os.environ.get("SECRET_KEY", "dev")\nif S == "dev":\n    raise RuntimeError("manca SECRET_KEY")',
    'S = os.environ["SECRET_KEY"] if not DEBUG else os.environ.get("SECRET_KEY", "dev")',
    'S = os.environ.get("SECRET_KEY") or secrets.token_hex(32)',
    'print("chiedi a", os.environ.get("APP_SECRETS_TEAM", "#sicurezza"))',
])
def test_segreto_con_riserva_python_casi_buoni(tmp_path, riga):
    assert _righe("crittografia", tmp_path, {"app.py": "import os, secrets\n" + riga + "\n"}, "cripto-segreto-riserva") == []


def test_segreto_con_riserva_del_database_e_file_di_prova(tmp_path):
    f = _uno("crittografia", tmp_path, {
        "db.py": 'import os\nP = os.environ.get("DB_PASSWORD", "postgres")\n',
        "config/development.py": 'import os\nSECRET_KEY = os.environ.get("SECRET_KEY", "dev")\n'}, "cripto-segreto-riserva")
    assert (f.path, f.severity) == ("db.py", Severity.LOW)
    assert "postgres" not in f.message  # il valore non si ripete nel messaggio


# ------------------------------------------------------------------ 4. codice prevedibile
_PY_CODICI = '''import hashlib, itertools, random, secrets, time, uuid
from datetime import datetime
{corpo}
'''


@pytest.mark.parametrize("corpo", [
    "def reset(email):\n    token = str(int(time.time()))\n    invia(email, token)",
    "def reset(email):\n    adesso = time.time()\n    token = hashlib.md5(f'{email}{adesso}'.encode()).hexdigest()\n    invia(token)",
    "def nuovo():\n    invite_code = f'INV-{datetime.now().timestamp()}'\n    return invite_code",
    "def nuovo():\n    reset_token = uuid.uuid1().hex\n    return reset_token",
    "def nuovo(contatore):\n    codice_invito = 'X' + str(contatore)\n    invite_code = 'X' + str(contatore)\n    return invite_code",
    "def recupera(email):\n    code = ''.join(random.choice('0123456789') for _ in range(6))\n    invia(email, code)",
    "def forgot(email):\n    invia(email, code=random.randint(100000, 999999))",
])
def test_codice_prevedibile_python(tmp_path, corpo):
    f = _uno("crittografia", tmp_path, {"app.py": _PY_CODICI.format(corpo=corpo)}, "cripto-codice-prevedibile")
    assert f.severity is Severity.MEDIUM


@pytest.mark.parametrize("corpo", [
    "def reset(email):\n    token = secrets.token_urlsafe(32)\n    token_expires = time.time() + 3600\n    invia(token, token_expires)",
    "def reset(email):\n    token = firma(email, time.time())\n    invia(token)",
    "def reset(email):\n    token = f'{secrets.token_hex(8)}-{time.time()}'\n    invia(token)",
    "def reset(chiave):\n    token = hashlib.sha256(f'{secret_key}{time.time()}'.encode()).hexdigest()",
    "def lobby():\n    code = random.randint(1000, 9999)\n    return code",
    "def verifica():\n    status_code = random.choice([200, 500])\n    error_code = str(time.time())\n    return status_code",
    "def aggiorna():\n    cancel_token = time.time()\n    cache_key = f'a{time.time()}'",
    "def avvia():\n    session_id = f'sessione-{int(time.time())}'\n    return session_id",
])
def test_codice_prevedibile_python_casi_buoni(tmp_path, corpo):
    assert _righe("crittografia", tmp_path, {"app.py": _PY_CODICI.format(corpo=corpo)}, "cripto-codice-prevedibile") == []


def test_codice_prevedibile_non_ripete_random_segreto(tmp_path):
    trovati = _lancia("crittografia", tmp_path, {
        "a.py": "import random\n\ndef reset():\n    reset_token = str(random.random())\n    return reset_token\n",
        "b.js": "function reset() {\n  const resetToken = Math.random().toString(36);\n  return resetToken;\n}\n"})
    assert sorted((f.path, f.rule_id) for f in trovati) == [("a.py", "cripto-random-segreto"), ("b.js", "cripto-random-segreto")]


def test_codice_prevedibile_javascript(tmp_path):
    assert _righe("crittografia", tmp_path, {
        "src/a.js": "function forgot(email) {\n  const token = Date.now().toString(36);\n  invia(email, token);\n}\n"
                    "const inviteCode = `INV-${Date.now()}`;\n"
                    "app.post('/verify', (req, res) => {\n  const code = Math.floor(100000 + Math.random() * 900000);\n  sms(code);\n});\n",
        "src/b.js": "let richiesta = 0;\nfunction cerca() {\n  const token = ++richiesta;\n  const tokenExpiry = Date.now() + 1000;\n"
                    "  const code = Math.floor(Math.random() * 10);\n  return [token, tokenExpiry, code];\n}\n"
                    "function reset() {\n  const token = randomUUID() + Date.now();\n  const resetToken = firma(Date.now());\n"
                    "  return token + resetToken;\n}\n",
    }, "cripto-codice-prevedibile") == [("src/a.js", 2), ("src/a.js", 5), ("src/a.js", 7)]


# ------------------------------------------------------------------ 2. permesso che in caso di errore dice si'
def test_permesso_in_errore_python(tmp_path):
    assert _righe("web", tmp_path, {"app.py": '''
def is_admin(user):
    try:
        return cerca_ruolo(user) == "admin"
    except Exception:
        return True


async def require_auth(request, call_next):
    try:
        controlla(request)
    except ValueError:
        return await call_next(request)
    if not request.user:
        raise PermissionError
    return await call_next(request)


def has_access(user):
    try:
        return cerca_ruolo(user)
    except Exception:
        return False


def is_token_expired(token):
    try:
        return scade(token)
    except Exception:
        return True


def can_write(path):
    try:
        return os.access(path, os.W_OK)
    except OSError:
        return True


def is_visible(user):
    try:
        return prova(user)
    except Exception:
        return True


def check_admin(user):
    try:
        return cerca(user)
    except KeyError:
        if user is None:
            raise
        return True
'''}, "web-permesso-in-errore") == [("app.py", 6), ("app.py", 13)]


def test_permesso_in_errore_javascript(tmp_path):
    assert _righe("web", tmp_path, {"src/auth.js": '''
async function canEdit(user, doc) {
  try {
    return await ruoli.trova(user, doc);
  } catch (e) {
    console.error(e);
    return true;
  }
}
const requireAuth = async (req, res, next) => {
  try {
    if (!(await verifica(req))) return res.status(401).end();
    next();
  } catch (e) {
    next();
  }
};
const hasAccess = (u) => api.ruolo(u).catch(() => true);
const requireAdmin = async (req, res, next) => {
  try { await verifica(req); next(); } catch (e) { next(e); }
};
const optionalAuth = async (req, res, next) => {
  try { req.user = await verifica(req); next(); } catch { next(); }
};
function isLoggedIn(req) { try { return leggi(req); } catch { return false; } }
function parseUser(req) { try { return leggi(req); } catch { return true; } }
'''}, "web-permesso-in-errore") == [("src/auth.js", 7), ("src/auth.js", 15), ("src/auth.js", 18)]


# ------------------------------------------------------------------ 3. elenco vuoto = tutti
def test_elenco_vuoto_javascript(tmp_path):
    f = _lancia("web", tmp_path, {"src/a.js": '''
function originOk(origin) { return allowedOrigins.length === 0 || allowedOrigins.includes(origin); }
function allowed(host) {
  if (!hosts.length) return true;
  return hosts.includes(host);
}
if (cfg.allowedUsers.length > 0 && !cfg.allowedUsers.includes(user)) { return nega(); }
function filtra(b) { return !stato.lingue.length || stato.lingue.includes(b.lingua); }
function estensione(f) { return allowedExtensions.length === 0 || allowedExtensions.includes(f); }
function chiuso(origin) { return allowedOrigins.length > 0 && allowedOrigins.includes(origin); }
'''})
    assert [(x.line, x.severity) for x in f if x.rule_id == "web-elenco-vuoto"] == [
        (2, Severity.LOW), (4, Severity.LOW), (7, Severity.LOW)]


def test_elenco_vuoto_python(tmp_path):
    assert _righe("web", tmp_path, {"bot.py": '''
def consentito(chat_id):
    if not ALLOWED_CHATS:
        return True
    return chat_id in ALLOWED_CHATS


def host_ok(host):
    return len(allowed_hosts) == 0 or host in allowed_hosts


def controlla(user):
    if ALLOWED_USERS and user not in ALLOWED_USERS:
        raise PermissionError


def chiuso(user):
    if not ALLOWED_USERS:
        return False
    return user in ALLOWED_USERS


def formato(ext):
    return not allowed_extensions or ext in allowed_extensions


def mostra(utente):
    return not selezionati or utente in selezionati
'''}, "web-elenco-vuoto") == [("bot.py", 3), ("bot.py", 9), ("bot.py", 13)]


# ------------------------------------------------------------------ 5. ambiente e debug
def test_ambiente_mostrato(tmp_path):
    trovati = _lancia("web", tmp_path, {
        "src/a.js": '''const express = require("express"); const app = express();
app.get("/stato", (req, res) => { res.json(process.env); });
app.get("/info", requireAdmin, (req, res) => res.status(200).json({ env: process.env }));
app.get("/porta", (req, res) => { res.json({ porta: process.env.PORT }); });
app.get("/debug/coda", (req, res) => { res.json(coda.stato()); });
if (process.env.NODE_ENV !== "production") {
  app.get("/debug/tutto", (req, res) => { res.json(coda.stato()); });
}
app.get("/debugger-guide", (req, res) => { res.send("guida"); });
app.listen(3000);
''',
        "app.py": '''import os
from flask import Flask, jsonify
app = Flask(__name__)


@app.get("/env")
def ambiente():
    dati = dict(os.environ)
    return jsonify(dati)


@app.get("/config")
def configurazione():
    return {k: str(v) for k, v in app.config.items()} if False else str(app.config)


@app.get("/uno")
def uno():
    return jsonify(porta=os.environ["PORT"], altra=os.environ.get("ALTRA"), nome=app.config["NOME"])
'''})
    assert sorted((f.path, f.line, f.rule_id, f.severity) for f in trovati if f.rule_id in ("web-mostra-ambiente", "web-rotta-debug")) == [
        ("app.py", 9, "web-mostra-ambiente", Severity.HIGH),
        ("src/a.js", 2, "web-mostra-ambiente", Severity.HIGH),
        ("src/a.js", 3, "web-mostra-ambiente", Severity.LOW),
        ("src/a.js", 5, "web-rotta-debug", Severity.LOW)]


def test_rotta_debug_su_un_server_locale_e_solo_una_nota(tmp_path):
    f = _uno("web", tmp_path, {"app.py": '''from flask import Flask
app = Flask(__name__)


@app.get("/debug")
def debug():
    return stato()


app.run(host="127.0.0.1")
'''}, "web-rotta-debug")
    assert f.severity is Severity.INFO


# ------------------------------------------------------------------ 6. GraphQL
def test_graphql_aperto(tmp_path):
    assert _righe("web", tmp_path, {
        "a.js": 'const s = new ApolloServer({ schema,\n  introspection: true,\n  plugins: [ApolloServerPluginLandingPageLocalDefault()] });\n',
        "b.js": 'const s = new ApolloServer({ schema, introspection: process.env.NODE_ENV !== "production" });\n',
        "c.js": 'app.use("/graphql", graphqlHTTP({ schema, graphiql: true }));\n',
        "d.js": 'if (process.env.NODE_ENV !== "production") {\n  app.use("/graphql", graphqlHTTP({ schema, graphiql: true }));\n}\n',
        "e.js": 'const opzioni = { introspection: true };\n',
        "f.py": 'app = GraphQL(schema, introspection=True)\nb = GraphQL(schema, introspection=DEBUG)\n',
    }, "web-graphql-aperto") == [("a.js", 2), ("c.js", 1), ("f.py", 1)]


# ------------------------------------------------------------------ 7, 8, 9. accesso
_LOGIN = '''const express = require("express"); const app = express();
app.post("/login", async (req, res) => {
  const user = await db.users.findOne({ email: req.body.email });
  if (!user) return res.status(404).json({ error: "utente inesistente" });
  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).json({ error: "password sbagliata" });
  req.session.userId = user.id;
  res.json({ ok: true });
});
'''


def test_login_senza_limite_rivela_utente_e_non_rinnova_la_sessione(tmp_path):
    regole = {f.rule_id: (f.line, f.severity) for f in _lancia("web", tmp_path, {"app.js": _LOGIN})}
    assert regole["web-login-senza-limite"] == (2, Severity.LOW)
    assert regole["web-login-rivela-utente"] == (4, Severity.LOW)
    assert regole["web-sessione-non-rinnovata"] == (6, Severity.LOW)


@pytest.mark.parametrize("altro", [
    {"package.json": json.dumps({"dependencies": {"express-rate-limit": "7.0.0"}})},
    {"nginx/sito.conf": "limit_req_zone $binary_remote_addr zone=accesso:10m rate=5r/m;\n"},
    {"lib/tentativi.js": "export function troppiTentativi(ip) { return conta(ip) > 5; }\n"},
])
def test_login_con_un_limitatore_da_qualche_parte(tmp_path, altro):
    assert _righe("web", tmp_path, {"app.js": _LOGIN, **altro}, "web-login-senza-limite") == []


def test_login_una_nota_sola_e_non_per_chi_delega(tmp_path):
    f = _uno("web", tmp_path, {
        "a.js": _LOGIN, "b.js": 'app.post("/reset-password", (req, res) => { cambia(req.body.password); res.end(); });\n',
        "c.js": 'app.post("/signin", async (req, res) => { await supabase.auth.signInWithPassword(req.body.password); });\n'},
        "web-login-senza-limite")
    assert "e altri 1" in f.message


def test_login_con_la_stessa_risposta(tmp_path):
    uguale = _LOGIN.replace("404", "401").replace("utente inesistente", "dati sbagliati").replace("password sbagliata", "dati sbagliati")
    una = _LOGIN.replace('  if (!user) return res.status(404).json({ error: "utente inesistente" });\n', "").replace("if (!(await", "if (!user || !(await")
    registrato = uguale.replace("  if (!user) return", '  if (!user) console.log("manca l\'utente");\n  if (!user) return')
    assert _righe("web", tmp_path, {"a.js": uguale, "b.js": una, "c.js": registrato}, "web-login-rivela-utente") == []


def test_login_rivela_utente_python(tmp_path):
    codice = '''from flask import Flask, request, jsonify
app = Flask(__name__)


@app.post("/login")
def login():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user is None:
        return jsonify(error="utente inesistente"), 404
    if not check_password_hash(user.hash, request.form["password"]):
        return jsonify(error="password sbagliata"), 401
    session["user"] = user.id
    return "ok"
'''
    uguale = codice.replace("404", "401").replace("utente inesistente", "dati").replace("password sbagliata", "dati")
    assert _righe("web", tmp_path, {"a.py": codice, "b.py": uguale}, "web-login-rivela-utente") == [("a.py", 8)]


def test_sessione_rinnovata_o_nel_cookie(tmp_path):
    buona = _LOGIN.replace("  req.session.userId = user.id;\n", "  req.session.regenerate(() => { req.session.userId = user.id; });\n")
    uscita = 'app.post("/logout", (req, res) => { req.session.userId = null; res.end(); });\n'
    assert _righe("web", tmp_path / "a", {"app.js": buona + uscita}, "web-sessione-non-rinnovata") == []
    assert _righe("web", tmp_path / "b", {"app.js": 'const s = require("cookie-session");\n' + _LOGIN}, "web-sessione-non-rinnovata") == []


# ------------------------------------------------------------------ 10. quante righe
def test_limite_senza_massimo_javascript(tmp_path):
    assert _righe("web", tmp_path, {"a.js": '''const express = require("express");
app.get("/a", async (req, res) => { res.json(await db.items.find().limit(Number(req.query.limit))); });
app.get("/b", async (req, res) => { const limit = parseInt(req.query.limit, 10) || 20; res.json(await Item.find().limit(limit)); });
app.get("/c", async (req, res) => { res.json(await prisma.item.findMany({ take: Number(req.query.take) })); });
app.get("/d", async (req, res) => { res.json(await db.items.find().limit(Math.min(Number(req.query.limit), 100))); });
app.get("/e", async (req, res) => { let n = Number(req.query.limit); if (n > 100) n = 100; res.json(await Item.find().limit(n)); });
app.get("/f", async (req, res) => { res.json(await db.items.find().limit(20)); });
app.get("/g", async (req, res) => { const { limit } = Schema.parse(req.query); res.json(await Item.find().limit(limit)); });
app.listen(80);
'''}, "web-limite-senza-massimo") == [("a.js", 2), ("a.js", 3), ("a.js", 4)]


def test_limite_senza_massimo_python(tmp_path):
    assert _righe("web", tmp_path, {
        "a.py": '''from flask import Flask, request
app = Flask(__name__)


@app.get("/a")
def a():
    return lista(Item.query.limit(int(request.args["limit"])).all())


@app.get("/b")
def b():
    limit = min(int(request.args.get("limit", 20)), 100)
    return lista(Item.query.limit(limit).all())


@app.get("/c")
def c():
    limit = int(request.args.get("limit", 20))
    return lista(con.execute("SELECT * FROM t LIMIT ?", (limit,)))
''',
        "b.py": '''from fastapi import FastAPI, Query
app = FastAPI()


@app.get("/a")
def a(limit: int = 20):
    return db.query(Item).limit(limit).all()


@app.get("/b")
def b(limit: int = Query(20, le=100)):
    return db.query(Item).limit(limit).all()


@app.get("/c")
def c(limit: int = 20):
    if limit > 100:
        raise ValueError
    return db.query(Item).limit(limit).all()
'''}, "web-limite-senza-massimo") == [("a.py", 7), ("a.py", 19), ("b.py", 7)]


# ------------------------------------------------------------------ 11. server locale
_WS = '''const { WebSocketServer } = require("ws"); const fs = require("fs");
const wss = new WebSocketServer({ port: 7777, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {%s
  ws.on("message", (m) => esegui(JSON.parse(m)));
});
function esegui(m) { fs.writeFileSync(m.file, m.testo); }
'''


def test_server_locale_javascript(tmp_path):
    f = _uno("server-aperti", tmp_path, {"src/ponte.js": _WS % ""}, "server-locale-senza-controllo")
    assert (f.path, f.line, f.severity) == ("src/ponte.js", 2, Severity.MEDIUM)
    assert "riga 6" in f.message and "WebSocket" in f.message


@pytest.mark.parametrize("nome, codice", [
    ("origin", _WS % '\n  if (req.headers.origin !== "app://x") return ws.close();'),
    ("token", _WS.replace("esegui(JSON.parse(m))", "esegui(JSON.parse(m), token)").replace("{ fs.", "{ if (m.token !== TOKEN) return; fs.") % ""),
    ("solo dati", _WS.replace("fs.writeFileSync(m.file, m.testo)", "return stato[m.nome]") % ""),
    ("registro", _WS.replace("fs.writeFileSync(m.file, m.testo)", "fs.appendFileSync(logFile, m.testo)") % ""),
    ("tubo", 'const s = require("net").createServer((c) => { fs.writeFileSync("a", "b"); });\ns.listen(1, "127.0.0.1");\n'),
])
def test_server_locale_javascript_casi_buoni(tmp_path, nome, codice):
    assert _righe("server-aperti", tmp_path, {"src/ponte.js": codice}, "server-locale-senza-controllo") == [], nome


def test_server_locale_in_piu_file(tmp_path):
    f = _uno("server-aperti", tmp_path, {
        "server.js": 'const http = require("http"); const { avvia } = require("./lib/azioni"); const HOST = "127.0.0.1";\n'
                     'http.createServer((req, res) => { avvia(req.url); res.end(); }).listen(8080, HOST);\n',
        "lib/azioni.js": 'const { spawn } = require("child_process");\nfunction avvia(u) {\n  spawn("notepad", [u]);\n}\n'
                         "module.exports = { avvia };\n"}, "server-locale-senza-controllo")
    assert "lib/azioni.js:3" in f.message and "avvia programmi" in f.message


def test_server_locale_python(tmp_path):
    codice = '''import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer


class Gestore(BaseHTTPRequestHandler):
    def do_POST(self):%s
        self.apri(self.path)

    def apri(self, nome):
        subprocess.run(["apri", nome])


HTTPServer(("127.0.0.1", 8000), Gestore).serve_forever()
'''
    f = _uno("server-aperti", tmp_path / "a", {"ponte.py": codice % ""}, "server-locale-senza-controllo")
    assert (f.line, f.severity) == (13, Severity.MEDIUM)
    controllo = '\n        if self.headers.get("Host") != "127.0.0.1:8000":\n            return'
    assert _righe("server-aperti", tmp_path / "b", {"ponte.py": codice % controllo}, "server-locale-senza-controllo") == []
    fuori = codice.replace('subprocess.run(["apri", nome])', "self.wfile.write(nome.encode())")
    assert _righe("server-aperti", tmp_path / "c", {"ponte.py": fuori % ""}, "server-locale-senza-controllo") == []


# ------------------------------------------------------------------ 12, 13. Electron
_PKG = {"package.json": json.dumps({"devDependencies": {"electron": "30.0.0"}})}


def test_aggiornamento_electron(tmp_path):
    trovati = _lancia("electron", tmp_path, {
        **_PKG,
        "main.js": 'const { autoUpdater } = require("electron-updater");\nautoUpdater.allowDowngrade = true;\n'
                   'autoUpdater.setFeedURL({ provider: "generic", url: "http://aggiorna.example/app" });\n',
        "buono.js": 'const { autoUpdater } = require("electron-updater");\nautoUpdater.allowDowngrade = false;\n'
                    'autoUpdater.setFeedURL({ provider: "generic", url: "https://aggiorna.example/app" });\n',
        "electron-builder.yml": "win:\n  verifyUpdateCodeSignature: false\npublish:\n  provider: generic\n  url: https://aggiorna.example\n"})
    assert sorted((f.path, f.line, f.rule_id, f.severity) for f in trovati) == [
        ("electron-builder.yml", 2, "electron-aggiornamento-senza-firma", Severity.MEDIUM),
        ("main.js", 2, "electron-aggiornamento-indietro", Severity.LOW),
        ("main.js", 3, "electron-aggiornamento-senza-firma", Severity.MEDIUM)]


_MAIN = '''const { app, BrowserWindow, ipcMain, shell } = require("electron"); const fs = require("fs");
const w = new BrowserWindow({});
ipcMain.handle("salva", (e, p, t) => {%s salva(p, t); });
ipcMain.on("apri", (e, u) => {%s shell.openPath(u); });
ipcMain.handle("versione", () => app.getVersion());
function salva(p, t) { fs.writeFileSync(p, t); }
%s
'''
_CHIUSA = 'w.webContents.on("will-navigate", (e) => e.preventDefault());\nw.webContents.setWindowOpenHandler(() => ({ action: "deny" }));'


def test_ipc_senza_mittente(tmp_path):
    f = _uno("electron", tmp_path, {**_PKG, "main.js": _MAIN % ("", "", "")}, "electron-ipc-senza-mittente")
    assert (f.line, f.severity) == (3, Severity.LOW)
    assert "chiama: salva, apri." in f.message and "scrive file, apre indirizzi o file" in f.message


@pytest.mark.parametrize("codice", [
    _MAIN % ("", "", _CHIUSA),                                                          # le finestre non escono dall'app
    _MAIN % (*['if (!e.senderFrame.url.startsWith("app://")) return;'] * 2, ""),
    _MAIN % (*["if (!daNoi(e)) return;"] * 2, "function daNoi(e) { return e.sender === w.webContents; }"),
    ('const { BrowserWindow, ipcMain } = require("electron"); const fs = require("fs");\nconst w = new BrowserWindow({});\n'
     'function gestisci(canale, fn) {\n  ipcMain.handle(canale, (e, ...a) => { if (e.sender !== w.webContents) throw 0; return fn(...a); });\n}\n'
     'gestisci("salva", (p, t) => fs.writeFileSync(p, t));\n'),
])
def test_ipc_casi_buoni(tmp_path, codice):
    assert _righe("electron", tmp_path, {**_PKG, "main.js": codice}, "electron-ipc-senza-mittente") == []


def test_ipc_con_una_funzione_che_registra_i_canali(tmp_path):
    f = _uno("electron", tmp_path, {**_PKG, "main.js": '''const { BrowserWindow, ipcMain } = require("electron");
const archivio = require("./archivio");
const w = new BrowserWindow({});
function gestisci(canale, fn) { ipcMain.handle(canale, (e, ...a) => fn(BrowserWindow.fromWebContents(e.sender), ...a)); }
gestisci("salva", (f, p, t) => archivio.salva(p, t));
gestisci("leggi", () => archivio.leggi());
''', "archivio.js": 'const fs = require("fs");\nfunction salva(p, t) { fs.writeFileSync(p, t); }\nfunction leggi() { return 1; }\n'
                    "module.exports = { salva, leggi };\n"}, "electron-ipc-senza-mittente")
    assert f.line == 5 and "chiama: salva." in f.message


def test_ipc_azioni_che_non_dipendono_da_chi_chiama(tmp_path):
    assert _righe("electron", tmp_path, {**_PKG, "main.js": '''const { BrowserWindow, ipcMain, shell } = require("electron");
const { execFile } = require("child_process");
const w = new BrowserWindow({});
ipcMain.handle("elenco", () => execFile("tasklist", ["/NH"], { windowsHide: true }));
ipcMain.handle("cartella", () => shell.openPath(archivio.radice()));
ipcMain.handle("nuova", () => {
  const f = new BrowserWindow({});
  f.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: "deny" }; });
});
'''}, "electron-ipc-senza-mittente") == []


# ================================================================= i pezzi dei tre moduli
@pytest.mark.parametrize(("nome", "tipo"), [
    ("reset_token", "certo"), ("inviteCode", "certo"), ("codice_invito", None), ("token", "forse"), ("new_code", "forse"),
    ("session_id", "sessione"), ("status_code", None), ("token_expires", None), ("cache_key", None), ("MAGIC_KEY", None), ("orario", None),
])
def test_quali_nomi_sono_codici_da_non_indovinare(nome, tipo):
    assert indovinabili._tipo_codice(nome) == tipo


def test_la_risposta_di_un_ramo_non_conta_il_registro():
    fn = ast.parse('def f():\n    log.error("utente ignoto")\n    flash("credenziali errate")\n    return pagina, 401\n').body[0]
    assert isinstance(fn, ast.FunctionDef)
    assert accessi._risposta_py(fn.body) == ("credenziali errate", 401)
    assert accessi._risposta_py(fn.body[:2]) is None  # senza return ne' raise il ramo prosegue


@pytest.mark.parametrize(("codice", "innocua"), [
    ('const child_process = require("child_process"); child_process.execFile("tasklist", ["/NH"])', True),
    ('const child_process = require("child_process"); child_process.execFile(programma, ["/NH"])', False),
    ('const child_process = require("child_process"); child_process.spawn("cmd.exe", ["/c", testo])', False),
    ("db.exec(sql); child.spawn(x)", True),  # niente child_process nel file
])
def test_programmi_scritti_per_intero_nel_codice(codice, innocua):
    js = CodiceJs(codice)
    m = locali._LANCIA_JS.search(codice)
    assert m and locali._innocua(js, m, locali._LANCIA) is innocua
