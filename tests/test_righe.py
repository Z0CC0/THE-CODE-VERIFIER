"""Le righe dei file del progetto si contano come le contano Python e gli strumenti: a capo solo con \\n, \\r\\n o \\r.
`str.splitlines()` divide anche su \\x0b, \\x0c, \\x85, U+2028...: un solo carattere cosi' spostava di una riga
estratti, commenti tcv: ignore e correzioni da li' in poi (successo in un .ps1 con \\x0b)."""

from tcv.engine import scan


def test_righe_come_splitlines_ma_solo_sugli_a_capo():
    from tcv.letture import righe
    assert righe("") == []
    assert righe("a\nb\n") == ["a", "b"] == "a\nb\n".splitlines()
    assert righe("a\r\nb\rc") == ["a", "b", "c"]
    assert righe("a\x0bb\x0cc\x85d\u2028e\nf") == ["a\x0bb\x0cc\x85d\u2028e", "f"]
    assert righe("a\n\n") == ["a", ""]


def _progetto(tmp_path):
    # il \x0b alla riga 1 non e' un a capo: per Python l'eval e' alla riga 3
    (tmp_path / "a.py").write_text('x = "uno\x0bdue"\n# commento\nrisultato = eval(input())  # tcv: ignore[B307] prova\n',
                                   encoding="utf-8")
    return tmp_path


def test_estratto_e_soppressione_alla_riga_giusta(tmp_path):
    r = scan(_progetto(tmp_path), only=["bandit"], cache=False)
    trovati = [f for f in r.findings if f.rule_id == "B307"]
    if not trovati:
        import pytest
        pytest.skip("bandit non installato")
    f = trovati[0]
    assert f.line == 3
    assert dict(f.snippet)[3].startswith("risultato = eval(")
    assert f.status.value == "suppressed"


def test_una_correzione_non_trasforma_il_carattere_in_un_a_capo(tmp_path):
    from tcv import correzioni
    testo = 'x = "uno\x0bdue"\ny = 1\n'
    assert correzioni._righe.__module__ == "tcv.correzioni"
    (tmp_path / "b.py").write_text(testo, encoding="utf-8")
    assert correzioni._righe(tmp_path / "b.py") == ['x = "uno\x0bdue"', "y = 1"]
