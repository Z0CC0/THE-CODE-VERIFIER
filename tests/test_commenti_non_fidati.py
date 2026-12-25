"""I commenti `tcv: ignore` non si riusano.

- Progetto non fidato: un commento vale solo se ne' la sua riga ne' quella del risultato sono state aggiunte o
  cambiate rispetto al ramo di destinazione. Prima bastava che lo stesso testo ci fosse in un punto qualsiasi del
  file: una pull request poteva copiare un commento esistente sopra il proprio codice nuovo.
- Sempre: la riga prima del risultato conta solo se contiene solo il commento. `x = f()  # tcv: ignore[r] ...`
  vale per la sua riga, non per quella dopo.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tcv.context import build_context
from tcv.enrich import INLINE_RE, SourceCache, apply_inline_suppressions, solo_commento
from tcv.models import Category, Finding, Severity, Status
from tcv.non_fidati import commenti_fidati, righe_invariate

# Costruiti mentre il collaudo gira: nessuno scanner li trova in questo file.
TOKEN_A = "ghp_" + "Zq8xK2mN4pR7sT1vW3yB5dF6hJ9kL0aC2eG4"
TOKEN_B = "ghp_" + "Yq9wL3nM5pS8tU2vX4zA6cE7gH0jK1bD3fF5"
COMMENTO = "# tcv: ignore[github-token] chiave dei collaudi"


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True).stdout


def _repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "prova@example.invalid")
    _git(root, "config", "user.name", "prova")
    _git(root, "config", "commit.gpgsign", "false")


def _scrivi(root: Path, rel: str, righe: list[str]) -> None:
    (root / rel).write_bytes(("\n".join(righe) + "\n").encode("utf-8"))


def _base_e_pr(root: Path, prima: list[str], dopo: list[str]) -> None:
    _repo(root)
    _scrivi(root, "conf.py", prima)
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    _git(root, "checkout", "-qb", "pr")
    _scrivi(root, "conf.py", dopo)
    _git(root, "commit", "-qam", "pr")


def test_commento_copiato_sopra_codice_nuovo_non_vale(tmp_path):
    """Il caso dell'elenco: stesso testo del commento, ma la riga e' nuova."""
    from tcv.engine import scan
    _base_e_pr(tmp_path, [COMMENTO, f'a = "{TOKEN_A}"'],
               [COMMENTO, f'a = "{TOKEN_A}"', "", COMMENTO, f'b = "{TOKEN_B}"'])
    fidato = scan(tmp_path, only=["secrets"], cache=False)
    assert not [f for f in fidato.active if f.rule_id == "github-token"]  # da fidato i due commenti valgono
    result = scan(tmp_path, only=["secrets"], untrusted=True, config_base="main", cache=False)
    attivi = sorted(f.line for f in result.active if f.rule_id == "github-token")
    assert attivi == [5]  # il commento vecchio sopra il codice vecchio vale ancora; la copia no
    assert any("aggiunti o cambiati" in w for w in result.warnings) or any(
        "aggiunti o cambiati" in n for f in result.active for n in f.notes)


def test_codice_cambiato_sotto_un_commento_vecchio_non_e_nascosto(tmp_path):
    _base_e_pr(tmp_path, [COMMENTO, f'a = "{TOKEN_A}"'], [COMMENTO, f'a = "{TOKEN_B}"'])
    fidato = commenti_fidati(tmp_path, "main")
    assert fidato("conf.py", 1) and not fidato("conf.py", 1, 2)


def test_righe_invariate_segue_gli_spostamenti(tmp_path):
    """Righe aggiunte sopra: le vecchie scendono ma restano invariate."""
    _base_e_pr(tmp_path, ["x = 1", COMMENTO, "y = 2"], ["nuova = 0", "", "x = 1", COMMENTO, "y = 2", COMMENTO])
    assert righe_invariate(tmp_path, "main", "conf.py") == {3, 4, 5}
    assert righe_invariate(tmp_path, "main", "non-esiste.py") == set()
    assert not commenti_fidati(tmp_path, None)("conf.py", 3)  # senza riferimento: mai


@pytest.mark.parametrize("riga, solo", [
    ("# tcv: ignore[r] motivo", True),
    ("    // tcv: ignore[r] motivo", True),
    ("# nota: tcv: ignore[r] motivo", True),
    (" * tcv: ignore[r] motivo", True),
    ("/* tcv: ignore[r] motivo */", True),
    ("<!-- tcv: ignore[r] motivo -->", True),
    ("-- tcv: ignore[r] motivo", True),
    ("' tcv: ignore[r] motivo", True),
    ("REM tcv: ignore[r] motivo", True),
    ("x = f()  # tcv: ignore[r] motivo", False),
    ("u = 6  // tcv: ignore[r] motivo", False),
    ("#define X 1 // tcv: ignore[r] motivo", False),
    ("*p = 0; // tcv: ignore[r] motivo", False),
    ("--i; // tcv: ignore[r] motivo", False),
    ("'a'.join(x)  # tcv: ignore[r] motivo", False),
    ("/* a */ int b; // tcv: ignore[r] motivo", False),
])
def test_solo_commento(riga, solo):
    assert solo_commento(riga, INLINE_RE.search(riga)) is solo


def test_la_riga_prima_conta_solo_se_e_solo_un_commento(tmp_path):
    """Il caso visto in tests/test_g13c.py: il commento in coda a una riga di codice copriva anche la riga dopo."""
    (tmp_path / "a.py").write_text("x = f()  # tcv: ignore[B602] questo si'\ny = g()\n# tcv: ignore[B602] e questo\n"
                                   "z = h()\n", encoding="utf-8")
    src = SourceCache(build_context(tmp_path))

    def risultato(n):
        return Finding(tool="bandit", rule_id="B602", message="m", severity=Severity.HIGH,
                       category=Category.SECURITY, path="a.py", line=n)
    stessa, dopo, sotto = risultato(1), risultato(2), risultato(4)
    apply_inline_suppressions([stessa, dopo, sotto], src)
    assert stessa.status is Status.SUPPRESSED and sotto.status is Status.SUPPRESSED
    assert dopo.status is Status.ACTIVE
