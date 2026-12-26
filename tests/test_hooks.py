import os
import subprocess
import sys

from tcv.cli import main
from tcv.hooks import MARKER


def _git_repo(path):
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    return path


def test_install_and_uninstall(project):
    _git_repo(project)
    assert main(["hook", "install", str(project), "--fail-on", "medium"]) == 0
    hook = project / ".git" / "hooks" / "pre-commit"
    text = hook.read_text(encoding="utf-8")
    assert MARKER in text and "--fail-on medium" in text and sys.executable.replace("\\", "/") in text
    if os.name != "nt":
        assert os.access(hook, os.X_OK)
    assert main(["hook", "uninstall", str(project)]) == 0 and not hook.exists()


def test_refuses_foreign_hook(project):
    _git_repo(project)
    hook = project / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert main(["hook", "install", str(project)]) == 2
    assert main(["hook", "install", str(project), "--force"]) == 0


def test_not_a_repo(tmp_path):
    assert main(["hook", "install", str(tmp_path)]) == 2


def test_hook_blocks_commit(project):
    """Il commit vero: git esegue lo script installato (su Windows con lo sh di Git per Windows, come per chi fa
    il commit)."""
    _git_repo(project)
    subprocess.run(["git", "-C", str(project), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(project), "config", "user.name", "t"], check=True)
    assert main(["hook", "install", str(project), "--fail-on", "low"]) == 0
    subprocess.run(["git", "-C", str(project), "add", "-A"], check=True)
    # requirements.txt has an unpinned package -> supply-chain low -> blocked
    res = subprocess.run(["git", "-C", str(project), "commit", "-qm", "x"], capture_output=True, text=True)
    assert res.returncode != 0 and "bloccato" in (res.stdout + res.stderr)


# ------------------------------------------------------------------ 1.1.5, punto 71: messaggi e file di stato
def _git_status(path) -> str:
    return subprocess.run(["git", "-C", str(path), "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True, check=True).stdout


def test_uninstall_senza_hook_non_dice_rimosso(project, capsys):
    """Prima: «rimosso hook pre-commit: niente da rimuovere» (rimosso e niente insieme), anche con l'hook di un altro."""
    _git_repo(project)
    assert main(["hook", "uninstall", str(project)]) == 0
    assert capsys.readouterr().out.strip() == "rimosso niente: nessun hook pre-commit"
    hook = project / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mio\n", encoding="utf-8")
    assert main(["hook", "uninstall", str(project)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("rimosso niente:") and "non e' di THE CODE VERIFIER" in out
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho mio\n"


def test_uninstall_fuori_da_un_repository(tmp_path, capsys):
    assert main(["hook", "uninstall", str(tmp_path)]) == 0
    assert "rimosso niente:" in capsys.readouterr().out


def test_install_dice_cosa_ha_fatto(project, capsys):
    _git_repo(project)
    assert main(["hook", "install", str(project)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("installato hook pre-commit fail_on=high")
    assert "Senza tcv-report/report.json" in out  # non c'e' il report: lo dice
    assert main(["hook", "install", str(project), "--fail-on", "medium"]) == 0
    assert capsys.readouterr().out.startswith("aggiornato hook pre-commit fail_on=medium")
    (project / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho mio\n", encoding="utf-8")
    (project / "tcv-report").mkdir()
    (project / "tcv-report" / "report.json").write_text("{}", encoding="utf-8")
    assert main(["hook", "install", str(project), "--force"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("installato hook pre-commit fail_on=high al posto di quello che c'era")
    assert "report.json" not in out  # il report c'e': niente consiglio di farlo


def test_i_file_di_stato_non_restano_fra_i_file_nuovi(project):
    """Prima: dopo `tcv hook install` git proponeva events.jsonl (e poi tcv-report/) fra i file nuovi."""
    _git_repo(project)
    prima = _git_status(project)
    assert main(["hook", "install", str(project)]) == 0
    (project / "tcv-report").mkdir()
    (project / "tcv-report" / "report.json").write_text("{}", encoding="utf-8")
    assert (project / "events.jsonl").is_file()
    assert _git_status(project) == prima
    assert not (project / ".gitignore").exists()
    exclude = (project / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert "events.jsonl" in exclude.splitlines() and "tcv-report/" in exclude.splitlines()
    assert main(["hook", "uninstall", str(project)]) == 0  # una seconda volta: niente righe doppie
    assert (project / ".git" / "info" / "exclude").read_text(encoding="utf-8") == exclude


def test_events_escluso_da_ogni_comando_in_un_repository(project):
    _git_repo(project)
    assert main(["exec", "settings.change", "soglia=high", "--data", str(project)]) == 0
    assert "events.jsonl" not in _git_status(project)
