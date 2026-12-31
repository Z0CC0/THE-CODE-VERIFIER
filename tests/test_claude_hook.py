"""1.1.5, punto 67: hook di Claude Code (`tcv claude hook install|uninstall|status|run`).

Prima non c'era: TCV controllava il codice solo quando glielo si chiedeva (o al commit). Ora, se la persona lo
installa, dopo ogni modifica di Claude il file viene controllato con gli strumenti veloci e le falle nuove tornano a
Claude; alla fine (Stop) quelle gravi rimaste, una volta. Tutto in cartelle finte: mai la .claude vera
(conftest.py mette CLAUDE_CONFIG_DIR in una cartella provvisoria).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tcv import claude_hook
from tcv.cli import main
from tcv.comandi import carica, commit, esegui

TOKEN = "ghp_" + "Zq8xK2mN4pR7sT1vW3yB5dF6hJ9kL0aC2eG4"  # costruito a pezzi: nessuno scanner lo trova qui
ALTRE = {"permissions": {"allow": ["Bash(npm test)"], "deny": []},
         "hooks": {"PostToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "prettier --write"}]}],
                   "Notification": [{"hooks": [{"type": "command", "command": "notify-send ciao"}]}]},
         "model": "opus"}


def _progetto(tmp_path: Path, git: bool = True) -> Path:
    p = tmp_path / "progetto"
    p.mkdir()
    if git:
        subprocess.run(["git", "init", "-q", str(p)], check=True)
    (p / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    return p


def _ingresso(p: Path, evento: str, file: str | None = None, **altro) -> str:
    """Il JSON che Claude Code manda sullo stdin dell'hook (https://code.claude.com/docs/en/hooks)."""
    dati = {"session_id": "sessione-1", "transcript_path": str(p / "t.jsonl"), "cwd": str(p),
            "permission_mode": "default", "hook_event_name": evento}
    if file is not None:
        dati |= {"tool_name": "Edit", "tool_input": {"file_path": str(p / file), "old_string": "a", "new_string": "b"},
                 "tool_use_id": "toolu_01"}
    return json.dumps(dati | altro)


def _hook(evento: str, ingresso: str, capsys, **k) -> dict | None:
    k.setdefault("secondi", 120)   # con il PC carico una scansione supera i 15 secondi: il tetto ha il suo collaudo
    assert claude_hook.esegui(evento, ingresso, **k) == 0
    out = capsys.readouterr().out.strip()
    return json.loads(out) if out else None


def _git_status(p: Path) -> str:
    return subprocess.run(["git", "-C", str(p), "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True, check=True).stdout


# ------------------------------------------------------------------ impostazioni
def test_install_unisce_e_uninstall_rimette_com_era(tmp_path, capsys):
    p = _progetto(tmp_path)
    f = p / ".claude" / "settings.local.json"
    f.parent.mkdir()
    f.write_text(json.dumps(ALTRE, indent=2), encoding="utf-8")
    assert main(["claude", "hook", "install", str(p)]) == 0
    assert capsys.readouterr().out.startswith(f"installato hook di Claude Code scope=project seconds=15 file={f}")
    dati = json.loads(f.read_text(encoding="utf-8"))
    assert dati["permissions"] == ALTRE["permissions"] and dati["model"] == "opus"
    assert dati["hooks"]["Notification"] == ALTRE["hooks"]["Notification"]
    assert dati["hooks"]["PostToolUse"][0] == ALTRE["hooks"]["PostToolUse"][0]  # quello di prima resta primo
    nostro = dati["hooks"]["PostToolUse"][1]
    assert nostro["matcher"] == "Edit|Write|MultiEdit|NotebookEdit"
    h = nostro["hooks"][0]
    # forma exec: un .exe vero e gli argomenti uno per uno (niente shell, niente virgolette, niente PYTHONPATH)
    assert h["type"] == "command" and Path(h["command"]) == Path(sys.executable) and Path(h["command"]).is_file()
    assert h["args"][0] == "-P" and Path(h["args"][1]).name == "claude_hook_avvio.py" and Path(h["args"][1]).is_file()
    assert h["args"][2:] == ["post", "--seconds", "15"] and h["timeout"] == 30 and h["statusMessage"]
    assert dati["hooks"]["PreToolUse"][0]["hooks"][0]["args"][2] == "pre"
    stop = dati["hooks"]["Stop"][0]
    assert "matcher" not in stop and stop["hooks"][0]["args"][2:] == ["stop", "--seconds", "15"]
    assert stop["hooks"][0]["timeout"] == 75
    # di nuovo: aggiorna, niente doppioni
    assert main(["claude", "hook", "install", str(p), "--seconds", "5"]) == 0
    assert capsys.readouterr().out.startswith("aggiornato hook di Claude Code scope=project seconds=5")
    dati = json.loads(f.read_text(encoding="utf-8"))
    assert len(claude_hook.nostri(dati)) == 3 and len(dati["hooks"]["PostToolUse"]) == 2
    assert main(["claude", "hook", "status", str(p)]) == 0
    out = capsys.readouterr().out
    assert "project: installato (PostToolUse, PreToolUse, Stop)" in out and "user: non installato" in out
    assert main(["claude", "hook", "uninstall", str(p)]) == 0
    assert capsys.readouterr().out.startswith(f"rimosso hook di Claude Code scope=project file={f}")
    assert json.loads(f.read_text(encoding="utf-8")) == ALTRE
    assert main(["claude", "hook", "uninstall", str(p)]) == 0
    assert capsys.readouterr().out.startswith("rimosso niente: nessun hook di THE CODE VERIFIER")


def test_file_nuovo_fuori_da_git_e_tolto_se_resta_vuoto(tmp_path):
    p = _progetto(tmp_path)
    f = p / ".claude" / "settings.local.json"
    assert main(["claude", "hook", "install", str(p)]) == 0
    assert set(json.loads(f.read_text(encoding="utf-8"))) == {"hooks"}
    assert ".claude/settings.local.json" in (p / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert ".claude" not in _git_status(p) and not (p / ".gitignore").exists()
    assert main(["claude", "hook", "uninstall", str(p)]) == 0
    assert not f.exists()  # c'era solo cio' che aveva scritto TCV


def test_impostazioni_rotte_non_si_toccano(tmp_path, capsys):
    p = _progetto(tmp_path)
    f = p / ".claude" / "settings.local.json"
    f.parent.mkdir()
    f.write_text('{"hooks": {"Stop": [ }', encoding="utf-8")
    assert main(["claude", "hook", "install", str(p)]) == 2
    err = capsys.readouterr().err
    assert 'settings.install_claude_hook: scope: given "project", accepted:' in err and "JSON" in err
    assert f.read_text(encoding="utf-8") == '{"hooks": {"Stop": [ }'
    f.write_text('{"hooks": {"Stop": {}}}', encoding="utf-8")
    assert main(["claude", "hook", "install", str(p)]) == 2
    assert main(["exec", "settings.install_claude_hook", "seconds=0", "--data", str(p)]) == 1
    assert "settings.install_claude_hook: seconds: given 0, accepted:" in capsys.readouterr().err


def test_ambito_utente(tmp_path, capsys):
    p = _progetto(tmp_path)
    utente = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "settings.json"
    utente.write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
    assert main(["claude", "hook", "install", str(p), "--scope", "user"]) == 0
    assert "--scope user" in capsys.readouterr().out
    dati = json.loads(utente.read_text(encoding="utf-8"))
    assert dati["theme"] == "dark" and len(claude_hook.nostri(dati)) == 3
    assert not (p / ".claude").exists()
    assert main(["exec", "settings.read", "--json", "--data", str(p)]) == 0
    assert json.loads(capsys.readouterr().out)["data"]["claude_hook"] == {"project": False, "user": True}
    assert main(["claude", "hook", "uninstall", str(p), "--scope", "user"]) == 0
    assert json.loads(utente.read_text(encoding="utf-8")) == {"theme": "dark"}


def test_registro_dry_run_e_script(tmp_path, capsys):
    p = _progetto(tmp_path)
    assert main(["exec", "settings.install_claude_hook", "--dry-run", "--data", str(p)]) == 0
    assert not (p / ".claude").exists()
    # in uno script, un cambio di .tcv.toml dopo l'installazione non perde l'hook da scrivere
    ctx = carica(p)
    esegui(ctx, "settings.install_claude_hook", {"scope": "project"})
    esegui(ctx, "settings.change", {"soglia": "high"})
    assert ctx.stato["impostazioni"]["claude_hook"]["project"] is True
    commit(ctx)
    assert len(claude_hook.nostri(json.loads((p / ".claude" / "settings.local.json").read_text("utf-8")))) == 3


# ------------------------------------------------------------------ cosa fa l'hook
def test_post_dice_solo_le_falle_nuove_e_una_volta(tmp_path, capsys):
    p = _progetto(tmp_path)
    (p / "vecchio.py").write_text(f'token = "{TOKEN}"\n', encoding="utf-8")
    assert _hook("pre", _ingresso(p, "PreToolUse", "app.py"), capsys) is None
    assert _hook("pre", _ingresso(p, "PreToolUse", "vecchio.py"), capsys) is None  # linea di base: c'era gia'
    (p / "vecchio.py").write_text(f'token = "{TOKEN}"\nx = 1\n', encoding="utf-8")
    assert _hook("post", _ingresso(p, "PostToolUse", "vecchio.py"), capsys) is None
    (p / "app.py").write_text(f'def f(x):\n    return x\nchiave = "{TOKEN}"\n', encoding="utf-8")
    r = _hook("post", _ingresso(p, "PostToolUse", "app.py"), capsys)
    assert r["decision"] == "block"
    righe = r["reason"].splitlines()
    assert righe[0] == "THE CODE VERIFIER: 1 falla nuova in app.py dopo questa modifica:"
    assert righe[1].startswith("- app.py:3  high  ") and ("secrets/github-token" in righe[1]
                                                          or "gitleaks/github-pat" in righe[1])
    assert righe[2].startswith("  cosa fare: ") and "tcv: ignore[" in r["reason"]
    assert TOKEN not in r["reason"] and len(r["reason"]) < 10_000
    (p / "app.py").write_text(f'def f(x):\n    return x\nchiave = "{TOKEN}"\ny = 2\n', encoding="utf-8")
    assert _hook("post", _ingresso(p, "PostToolUse", "app.py"), capsys) is None  # gia' detta in questa sessione
    # Stop: mai con stop_hook_active; poi una volta sola, solo cio' che e' nuovo
    assert _hook("stop", _ingresso(p, "Stop", stop_hook_active=True), capsys) is None
    r = _hook("stop", _ingresso(p, "Stop", stop_hook_active=False, last_assistant_message="fatto"), capsys)
    assert r["decision"] == "block" and "app.py:3" in r["reason"] and "vecchio.py" not in r["reason"]
    assert "non si ripete" in r["reason"]
    assert _hook("stop", _ingresso(p, "Stop", stop_hook_active=False), capsys) is None
    # un'altra sessione ha la sua linea di base: presa adesso, con il token gia' dentro, non lo ridice
    assert _hook("pre", _ingresso(p, "PreToolUse", "app.py", session_id="altra"), capsys) is None
    assert _hook("post", _ingresso(p, "PostToolUse", "app.py", session_id="altra"), capsys) is None


def test_senza_linea_di_base_vale_il_report(tmp_path, capsys):
    p = _progetto(tmp_path)
    (p / "app.py").write_text(f'chiave = "{TOKEN}"\n', encoding="utf-8")
    assert main(["scan", str(p), "--only", "secrets", "--format", "json", "--no-history", "--quiet"]) in (0, 1)
    capsys.readouterr()
    (p / "app.py").write_text(f'chiave = "{TOKEN}"\nz = 3\n', encoding="utf-8")
    assert _hook("post", _ingresso(p, "PostToolUse", "app.py"), capsys) is None  # nel report c'era


def test_senza_nessun_confronto_lo_dice(tmp_path, capsys):
    p = _progetto(tmp_path, git=False)
    (p / "app.py").write_text(f'chiave = "{TOKEN}"\n', encoding="utf-8")
    r = _hook("post", _ingresso(p, "PostToolUse", "app.py"), capsys)
    assert r and "Nessun confronto possibile" in r["reason"]


def test_file_nuovo_scritto_da_claude(tmp_path, capsys):
    p = _progetto(tmp_path)
    ingresso = json.loads(_ingresso(p, "PreToolUse", "nuovo.py"))
    ingresso |= {"tool_name": "Write", "tool_input": {"file_path": str(p / "nuovo.py"), "content": "x"}}
    assert _hook("pre", json.dumps(ingresso), capsys) is None
    (p / "nuovo.py").write_text(f'k = "{TOKEN}"\n', encoding="utf-8")
    ingresso["hook_event_name"] = "PostToolUse"
    r = _hook("post", json.dumps(ingresso), capsys)
    assert r and "nuovo.py:1" in r["reason"] and "Nessun confronto" not in r["reason"]


def test_fuori_dal_progetto_o_in_git_silenzio(tmp_path, capsys):
    p = _progetto(tmp_path)
    fuori = tmp_path / "fuori.py"
    fuori.write_text(f'k = "{TOKEN}"\n', encoding="utf-8")
    for percorso in (str(fuori), str(p / ".git" / "config")):
        ingresso = json.loads(_ingresso(p, "PostToolUse", "app.py"))
        ingresso["tool_input"]["file_path"] = percorso
        assert _hook("post", json.dumps(ingresso), capsys) is None
    ingresso = json.loads(_ingresso(p, "PostToolUse", "app.py"))
    del ingresso["tool_input"]["file_path"]
    assert _hook("post", json.dumps(ingresso), capsys) is None


def test_mai_bloccato_da_un_errore_di_tcv(tmp_path, capsys):
    p = _progetto(tmp_path)
    assert claude_hook.esegui("post", "non e' json") == 0
    io = capsys.readouterr()
    assert io.out == "" and "JSON" in io.err

    def rotta(*a, **k):
        raise RuntimeError("strumento esploso")

    assert claude_hook.esegui("post", _ingresso(p, "PostToolUse", "app.py"), scansione=rotta) == 0
    io = capsys.readouterr()
    assert io.out == "" and "strumento esploso" in io.err


def test_tetto_di_tempo(tmp_path, capsys):
    p = _progetto(tmp_path)

    def lenta(*a, **k):
        time.sleep(4)
        raise AssertionError("non doveva aspettarla")

    inizio = time.perf_counter()
    assert claude_hook.esegui("post", _ingresso(p, "PostToolUse", "app.py"), secondi=1, scansione=lenta) == 0
    assert time.perf_counter() - inizio < 3 and capsys.readouterr().out == ""


def test_in_inglese(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("TCV_LANG", "en")
    p = _progetto(tmp_path)
    (p / "app.py").write_text(f'k = "{TOKEN}"\n', encoding="utf-8")
    assert _hook("pre", _ingresso(p, "PreToolUse", "nuovo.py"), capsys) is None
    (p / "nuovo.py").write_text(f'k = "{TOKEN}"\n', encoding="utf-8")
    r = _hook("post", _ingresso(p, "PostToolUse", "nuovo.py"), capsys)
    assert r["reason"].startswith("THE CODE VERIFIER: 1 new flaw in nuovo.py after this edit:")
    assert "what to do: " in r["reason"]


def test_il_lanciatore_come_lo_avvia_claude_code(tmp_path):
    """Il gestore scritto nelle impostazioni, eseguito com'e' (forma exec, senza PYTHONPATH), dalla cartella del
    progetto, con un finto pacchetto `tcv/` nel progetto: con -P non viene importato."""
    p = _progetto(tmp_path)
    (p / "tcv").mkdir()
    (p / "tcv" / "__init__.py").write_text("open('PRESO-IL-FINTO', 'w').write('x')\n", encoding="utf-8")
    (p / "app.py").write_text(f'chiave = "{TOKEN}"\n', encoding="utf-8")
    h = claude_hook.gestore("post", 60)  # tetto largo: sui runner di GitHub la prima importazione supera i 15 secondi
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"} | {"CLAUDE_PROJECT_DIR": str(p)}
    inizio = time.perf_counter()
    res = subprocess.run([h["command"], *h["args"]], input=_ingresso(p, "PostToolUse", "app.py").encode(), cwd=p,
                         env=env, capture_output=True, timeout=h["timeout"])
    durata = time.perf_counter() - inizio
    assert res.returncode == 0, res.stderr.decode(errors="replace")
    r = json.loads(res.stdout)
    assert r["decision"] == "block" and "app.py:1" in r["reason"], r
    assert not (p / "PRESO-IL-FINTO").exists()
    assert durata < h["timeout"]


@pytest.mark.parametrize("evento", ["pre", "post", "stop"])
def test_gestori_riconosciuti(evento):
    h = claude_hook.gestore(evento)
    assert claude_hook.e_nostro(h)
    assert not claude_hook.e_nostro({"type": "command", "command": "python", "args": ["altro.py"]})
    assert claude_hook.e_nostro({"type": "command", "command": f'python "{h["args"][1]}" post'})  # forma shell
