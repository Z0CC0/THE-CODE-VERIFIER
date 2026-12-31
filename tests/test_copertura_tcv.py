"""Punto 100: le parti di TCV meno coperte dai collaudi (scaricamento degli strumenti, libreria di lettura, tsc)."""

import io
import json
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from tcv import download, leggi
from tcv.download import _get as _GET_VERO  # preso prima che il collaudo vieti la rete (conftest)

FP_A, FP_B, FP_S = "9e6e6d85fcb3643534d0", "9e6e1111aaaabbbbcccc", "1234567890abcdef1234"


def _finding(fp, tool, rule, path, line, sev="high", cat="security", status="active"):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in {path}", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}


# ------------------------------------------------------------------ download: rete
class _Risposta(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_get_solo_https_con_limite_e_token_solo_a_github(monkeypatch):
    viste = []

    def urlopen(req, timeout):
        viste.append(dict(req.header_items()))
        return _Risposta(b"x" * 10)

    monkeypatch.setattr(download.urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("GITHUB_TOKEN", "segreto-finto")
    with pytest.raises(download.DownloadError, match="non https"):
        _GET_VERO("http://example.com/a")
    assert viste == []
    assert _GET_VERO("https://api.github.com/repos/x/y") == b"x" * 10
    assert viste[-1]["Authorization"] == "Bearer segreto-finto"
    _GET_VERO("https://github.com/x/y/releases/download/v1/a.zip")
    assert "Authorization" not in viste[-1]
    monkeypatch.setattr(download, "MAX_BYTES", 5)
    with pytest.raises(download.DownloadError, match="troppo grande"):
        _GET_VERO("https://github.com/x")

    def rotta(req, timeout):
        raise OSError("connessione rifiutata")
    monkeypatch.setattr(download.urllib.request, "urlopen", rotta)
    with pytest.raises(download.DownloadError, match="rete: connessione rifiutata"):
        _GET_VERO("https://github.com/x")


def test_sistema(monkeypatch):
    monkeypatch.setattr(download.sys, "platform", "darwin")
    monkeypatch.setattr(download.platform, "machine", lambda: "aarch64")
    assert download.system() == ("macos", "arm64")
    monkeypatch.setattr(download.sys, "platform", "linux")
    monkeypatch.setattr(download.platform, "machine", lambda: "AMD64")
    assert download.system() == ("linux", "x64")


_FEED = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata"
      xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices">
  <entry><content src="https://www.powershellgallery.com/api/v2/package/PSScriptAnalyzer/1.0.0"/>
    <m:properties><d:Version>1.0.0</d:Version><d:IsLatestVersion>false</d:IsLatestVersion></m:properties></entry>
  <entry><content src="{url}"/>
    <m:properties><d:Version>1.24.0</d:Version><d:IsLatestVersion>true</d:IsLatestVersion>
      <d:PackageHashAlgorithm>{algo}</d:PackageHashAlgorithm><d:PackageHash>abc==</d:PackageHash></m:properties>
  </entry>
</feed>"""


def test_galleria_powershell(monkeypatch):
    buono = "https://www.powershellgallery.com/api/v2/package/PSScriptAnalyzer/1.24.0"
    monkeypatch.setattr(download, "_get", lambda url, accept="": _FEED.format(url=buono, algo="SHA512").encode())
    info = download._da_galleria("psscriptanalyzer", "PSScriptAnalyzer")
    assert info == {"versione": "1.24.0", "file": "PSScriptAnalyzer.1.24.0.nupkg", "url": buono,
                    "impronta": "abc==", "algoritmo": "sha512-base64"}
    with pytest.raises(download.DownloadError, match="nome di modulo"):
        download._da_galleria("x", "nome con spazi")
    monkeypatch.setattr(download, "_get", lambda url, accept="": _FEED.format(url=buono, algo="SHA256").encode())
    with pytest.raises(download.DownloadError, match="SHA-512"):
        download._da_galleria("x", "PSScriptAnalyzer")
    monkeypatch.setattr(download, "_get", lambda url, accept="": _FEED.format(url="https://altro/x",
                                                                                algo="SHA512").encode())
    with pytest.raises(download.DownloadError, match="SHA-512"):
        download._da_galleria("x", "PSScriptAnalyzer")
    monkeypatch.setattr(download, "_get", lambda url, accept="": b"<non xml")
    with pytest.raises(download.DownloadError, match="non valida"):
        download._da_galleria("x", "PSScriptAnalyzer")
    vuoto = '<feed xmlns="http://www.w3.org/2005/Atom"></feed>'
    monkeypatch.setattr(download, "_get", lambda url, accept="": vuoto.encode())
    with pytest.raises(download.DownloadError, match="nessuna versione"):
        download._da_galleria("x", "PSScriptAnalyzer")


def test_latest_risposte_sbagliate(monkeypatch):
    monkeypatch.setattr(download, "system", lambda: ("windows", "x64"))
    monkeypatch.setattr(download, "_get", lambda url, accept="": b"non json")
    with pytest.raises(download.DownloadError, match="non valida"):
        download.latest("gitleaks")
    monkeypatch.setattr(download, "_get", lambda url, accept="": json.dumps({"assets": [{"name": "altro.zip"}]}).encode())
    with pytest.raises(download.DownloadError, match="nessun file"):
        download.latest("gitleaks")


def test_latest_senza_il_file_per_questo_sistema_prende_la_versione_prima(monkeypatch):
    """Un programma puo' uscire senza il file per i Mac con chip Apple: si usa la versione di prima, mai una di prova."""
    monkeypatch.setattr(download, "system", lambda: ("macos", "arm64"))
    def versione(tag, *file, **altro):
        base = f"https://github.com/lycheeverse/lychee/releases/download/{tag}/"
        return {"tag_name": tag, "assets": [{"name": f, "digest": "sha256:" + "a" * 64, "browser_download_url": base + f} for f in file], **altro}
    mac, altro = "lychee-aarch64-apple-darwin.tar.gz", "lychee-x86_64-apple-darwin.tar.gz"
    tutte = [versione("v4", altro), versione("v3", mac, prerelease=True), versione("v2", mac, altro), versione("v1", mac)]
    chiesti = []
    monkeypatch.setattr(download, "_get", lambda url, accept="": chiesti.append(url) or json.dumps(
        tutte[0] if url.endswith("/latest") else tutte).encode())
    assert download.latest("lychee")["versione"] == "v2" and len(chiesti) == 2
    tutte[0] = versione("v4", mac)
    assert download.latest("lychee")["versione"] == "v4" and len(chiesti) == 3   # l'ultima ha il file: basta quella


# ------------------------------------------------------------------ download: archivi e manifesto
def test_tar_con_collegamento_rifiutato(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        voce = tarfile.TarInfo("strumento")
        voce.type, voce.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(voce)
    with pytest.raises(download.DownloadError, match="non ammesso"):
        download._extract(buf.getvalue(), "x.tar.gz", tmp_path)
    with pytest.raises(download.DownloadError, match="non c'e'"):
        download._executable(tmp_path, "assente", "assente.zip")


def test_integrita_aggiornamenti_rimozione(monkeypatch, tmp_path):
    radice = download.tools_dir()
    radice.mkdir(parents=True, exist_ok=True)
    exe = radice / "gitleaks" / "gitleaks.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"MZ-originale")
    altro = radice / "trivy" / "trivy.exe"
    altro.parent.mkdir()
    altro.write_bytes(b"MZ")
    manifesto = {"gitleaks": {"versione": "v1", "percorso": str(exe), "impronta_eseguibile": download._impronta(exe)},
                 "trivy": {"versione": "v2", "percorso": str(altro)},
                 "hadolint": {"versione": "v3", "percorso": str(radice / "manca.exe")}, "rotto": "x"}
    (radice / download.MANIFEST).write_text(json.dumps(manifesto), encoding="utf-8")
    assert download.verifica_integrita() == {"gitleaks": "integro", "trivy": "senza impronta", "hadolint": "mancante"}
    exe.write_bytes(b"MZ-cambiato")
    assert download.verifica_integrita()["gitleaks"] == "alterato"
    assert set(download.installed()) == {"gitleaks", "trivy"}
    assert download.find("gitleaks") == str(exe)

    def ultima(tool):
        if tool == "trivy":
            raise download.DownloadError("rete")
        return {"versione": "v9"}
    monkeypatch.setattr(download, "latest", ultima)
    assert download.aggiornamenti() == {"gitleaks": ("v1", "v9")}
    assert download.remove("gitleaks") and not exe.exists()
    assert not download.remove("gitleaks")
    assert "gitleaks" not in json.loads((radice / download.MANIFEST).read_text(encoding="utf-8"))


def test_find_negli_ambienti_degli_strumenti(monkeypatch):
    radice = download.tools_dir()
    (radice / "checkov" / "venv" / "Scripts").mkdir(parents=True)
    (radice / "pyright" / "node" / "node_modules" / ".bin").mkdir(parents=True)
    trovati = {str(radice / "checkov" / "venv" / "Scripts"): "checkov.exe",
               str(radice / "pyright" / "node" / "node_modules" / ".bin"): "pyright.cmd"}
    monkeypatch.setattr(download.shutil, "which",
                        lambda name, path=None: f"{path}/{trovati[path]}" if trovati.get(path, "").startswith(name)
                        else None)
    assert download.find("checkov").endswith("checkov.exe")
    assert download.find("pyright").endswith("pyright.cmd")
    assert download.find("python") is None and download.find("niente") is None


# ------------------------------------------------------------------ leggi: le domande sui dati
@pytest.fixture
def progetto(tmp_path):
    d = tmp_path / "p"
    (d / "tcv-report").mkdir(parents=True)
    risultati = [_finding(FP_A, "bandit", "B608", "src/db.py", 2),
                 _finding(FP_B, "opengrep", "sqli", "src/db.py", 3, sev="medium"),
                 _finding(FP_S, "ruff", "F401", "src/web.py", 1, sev="low", cat="quality", status="suppressed")]
    risultati[1]["trace"] = [["src/db.py", 1, "input()"], ["src/db.py", 3, "execute"]]
    (d / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
        "root": str(d), "project": {"files": 2}, "scores": {"security": 70, "quality": 100},
        "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 1, "duration_s": 0.1, "version": "1"}],
        "summary": {"active": 2, "suppressed": 1}, "findings": risultati, "limits": []}), encoding="utf-8")
    leggi.apri(d)
    yield d
    leggi.apri(Path("."))


def test_leggi_domande_frequenti(progetto, capsys):
    assert leggi.uno("select count(*) from risultati") == 3
    assert leggi.uno("select id from risultati where id = 'nessuno'") is None
    assert {r["regola"] for r in leggi.risultati(gravita="medium")} == {"B608", "sqli"}
    assert [r["regola"] for r in leggi.risultati(strumento="bandit", percorso="src\\db", limite=5)] == ["B608"]
    assert len(leggi.risultati(solo_attivi=False, categoria="quality")) == 1
    voce = leggi.risultato(FP_B[:6])
    assert voce and [p["testo"] for p in voce["percorso_dei_dati"]] == ["input()", "execute"]
    assert leggi.risultato("zz") is None
    assert len(leggi.peggiori(1)) == 1
    assert leggi.conteggi() == {"high": 1, "medium": 1}
    assert leggi.conteggi("stato", solo_attivi=False) == {"active": 2, "suppressed": 1}
    with pytest.raises(ValueError):
        leggi.conteggi("messaggio")
    assert leggi.file_piu_colpiti()[0]["percorso"] == "src/db.py"
    assert leggi.regole_piu_frequenti(1)[0]["risultati"] == 1
    assert leggi.andamento() == [] and leggi.verdetti() == []
    assert "risultati" in leggi.viste() and "passi" in leggi.viste()["risultati"]
    leggi.mostra([])
    leggi.mostra(leggi.risultati(solo_attivi=False), limite=1)
    testo = capsys.readouterr().out
    assert testo.startswith("niente") and "(3 righe, 1 mostrate)" in testo


def test_leggi_sola_lettura(progetto):
    for query in ("delete from _risultati", "insert into _verdetti values (1)", "pragma query_only = 0"):
        with pytest.raises(PermissionError):
            leggi.sql(query)
    with pytest.raises(PermissionError):
        leggi.sql("with x as (select 1) delete from _risultati")


# ------------------------------------------------------------------ tsc
def test_tsc_gestore_e_lettura(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools import typescript
    from tcv.tools.base import ToolFailure
    assert typescript._gestore(tmp_path) is None
    (tmp_path / "yarn.lock").write_text("", encoding="utf-8")
    assert typescript._gestore(tmp_path)[0] == "yarn"
    (tmp_path / ".yarnrc.yml").write_text("", encoding="utf-8")
    assert typescript._gestore(tmp_path) is None
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    assert typescript._gestore(tmp_path)[0] == "npm"
    (tmp_path / "pnpm-lock.yaml").write_text("", encoding="utf-8")
    assert typescript._gestore(tmp_path)[0] == "pnpm"
    assert not typescript._vuole_installare(tmp_path)
    (tmp_path / ".tcv.toml").write_text('[typescript]\ndipendenze = "installa"\n', encoding="utf-8")
    assert typescript._vuole_installare(tmp_path)

    (tmp_path / "a.ts").write_text("let x: number = 'a'\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    tool, cfg = typescript.Tsc(), Config()
    comandi = []

    def run(cmd, cwd=None, timeout=None):
        comandi.append(cmd[0])
        if "install" in cmd:
            return SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False)
        return SimpleNamespace(returncode=2, timed_out=False, stderr="",
                               stdout="a.ts(1,5): error TS2322: Type 'string' is not assignable to type 'number'.\n"
                                      "a.ts(2,1): error TS2307: Cannot find module 'x'.\n")
    monkeypatch.setattr(typescript, "run", run)
    monkeypatch.setattr(typescript, "which", lambda name: f"/bin/{name}")
    trovati, nota = tool.scan("/bin/tsc", ctx, cfg, tmp_path)
    assert [(f.rule_id, f.line) for f in trovati] == [("TS2322", 1)]
    assert "pnpm" in nota and comandi == ["/bin/pnpm", "/bin/tsc"]
    cfg.untrusted = True
    with pytest.raises(ToolFailure, match="non fidato"):
        tool.scan("/bin/tsc", ctx, cfg, tmp_path)


# ------------------------------------------------------------------ difetti trovati dal punto 99
def test_costanti_js_senza_ritorni_esponenziali():
    import time
    from tcv.tools.sorgente import costanti_js
    pesante = "const K = '" + "\\\\a" * 140 + "\n"  # tante barre e nessuna virgoletta di chiusura entro 300 caratteri
    inizio = time.time()
    assert costanti_js(pesante * 50) == {}
    assert time.time() - inizio < 2
    assert costanti_js("const K = 'a\\\\'; const B = Buffer.from(\"xyz\")") == {"K": "a\\\\", "B": "xyz"}


def test_data_senza_fuso_dei_registri():
    from tcv.tools.dependencies import _parse_time
    assert _parse_time("2010-05-05").tzinfo is not None
    assert _parse_time("non una data") is None


def test_segreti_righe_lunghe_veloci():
    import time
    from tcv.tools.secrets import check_line
    inizio = time.time()
    for _ in range(50):
        assert check_line("x" * 1990, True) is None
    assert time.time() - inizio < 2
    assert check_line('api_key = "Zq8f3kLm9Xw2Rt7Yp4Bv"')[0] == "generic-secret"  # tcv: ignore[generic-api-key,generic-secret] valore finto del collaudo


def test_web_riconosce_i_controlli_scritti_in_italiano(tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools.web import Web
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI, Depends\napp = FastAPI()\n\n"
        "def utente_corrente():\n    ...\n\n"
        "@app.get('/profilo')\ndef profilo(u=Depends(utente_corrente)):\n    return u\n\n"
        "@app.post('/ordini')\ndef nuovo_ordine(u=Depends(utente_corrente)):\n    return 1\n\n"
        "@app.delete('/ordini/{n}')\ndef cancella(n: int):\n    return n\n", encoding="utf-8")
    out, _ = Web().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert [(f.rule_id, f.line) for f in out if f.rule_id == "web-senza-autenticazione"] == [
        ("web-senza-autenticazione", 16)]
