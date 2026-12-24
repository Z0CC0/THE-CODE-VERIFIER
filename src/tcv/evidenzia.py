"""Colori della sintassi, semplici e senza librerie: parole chiave, testi, numeri e commenti.

Riga per riga (i commenti e i testi su piu' righe non si seguono): basta per leggere un pezzo di codice in un
report. Il linguaggio si deduce dall'estensione del file.
"""

from __future__ import annotations

import re
from html import escape

_PY = ("and as assert async await break class continue def del elif else except False finally for from global if "
       "import in is lambda None nonlocal not or pass raise return True try while with yield match case self")
_JS = ("async await break case catch class const continue debugger default delete do else export extends false "
       "finally for function if import in instanceof let new null of return static super switch this throw true try "
       "typeof undefined var void while with yield interface type enum implements private public protected readonly")
_C = ("auto bool break case catch char class const continue default delete do double else enum extern false float "
      "for goto if inline int long namespace new null nullptr private protected public return short signed sizeof "
      "static struct switch template this throw true try typedef union unsigned using virtual void volatile while "
      "string var async await foreach in is lock out ref override sealed fn let mut impl pub use mod match loop "
      "self Self crate where trait dyn move unsafe input extern func go package import defer chan select type map "
      "interface final extends implements throws import package")
_SH = ("if then else elif fi for while do done case esac in function return local export echo exit set unset "
       "source shift")
_PS = ("begin break catch class continue data do dynamicparam else elseif end exit filter finally for foreach from "
       "function if in param process return switch throw trap try until using while $true $false $null")
_SQL = ("select from where insert into values update set delete create table drop alter and or not null join left "
        "right inner outer on group by order having limit as distinct union all policy function returns security "
        "definer invoker grant revoke to enable row level begin end language")
_YAML = "true false null yes no on off"

LINGUAGGI = {
    "python": (_PY, ("#",), ()),
    "javascript": (_JS, ("//",), ("`",)),
    "typescript": (_JS, ("//",), ("`",)),
    "c": (_C, ("//",), ()),
    "csharp": (_C, ("//",), ()),
    "rust": (_C, ("//",), ()),
    "go": (_C, ("//",), ("`",)),
    "java": (_C, ("//",), ()),
    "mql": (_C, ("//",), ()),
    "php": (_C + " echo function", ("//", "#"), ()),
    "ruby": (_PY + " end def module require elsif unless", ("#",), ()),
    "shell": (_SH, ("#",), ()),
    "powershell": (_PS, ("#",), ()),
    "sql": (_SQL, ("--",), ()),
    "yaml": (_YAML, ("#",), ()),
    "toml": (_YAML, ("#",), ()),
    "ini": ("", (";", "#"), ()),
    "dockerfile": ("FROM RUN CMD COPY ADD ENV ARG WORKDIR USER EXPOSE ENTRYPOINT LABEL VOLUME AS", ("#",), ()),
    "json": ("true false null", (), ()),
}

_ESTENSIONI = {
    ".py": "python", ".pyw": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".vue": "typescript", ".svelte": "typescript", ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".hpp": "c",
    ".cs": "csharp", ".rs": "rust", ".go": "go", ".java": "java", ".kt": "java", ".kts": "java", ".swift": "c",
    ".mq4": "mql", ".mq5": "mql", ".mqh": "mql", ".php": "php", ".rb": "ruby", ".sh": "shell", ".bash": "shell",
    ".zsh": "shell", ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell", ".sql": "sql",
    ".yml": "yaml", ".yaml": "yaml", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".json": "json",
    ".cmd": "ini", ".bat": "ini",
}


def linguaggio(percorso: str | None) -> str:
    """Il linguaggio di un file dal nome (testo se non si conosce)."""
    if not percorso:
        return "testo"
    nome = percorso.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if nome == "dockerfile" or nome.startswith("dockerfile."):
        return "dockerfile"
    punto = nome.rfind(".")
    return _ESTENSIONI.get(nome[punto:], "testo") if punto >= 0 else "testo"


_NUMERO = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b")
_PAROLA = re.compile(r"\$?[A-Za-z_][A-Za-z0-9_]*")


_COMMENTI_A_BLOCCO = ("c", "csharp", "rust", "go", "java", "mql", "javascript", "typescript", "php")


def _virgolette(testo: str, i: int) -> int:
    """Dove finisce il testo tra virgolette che comincia in i (le barre rovesciate saltano il carattere dopo)."""
    ch, j, n = testo[i], i + 1, len(testo)
    while j < n and testo[j] != ch:
        j += 2 if testo[j] == "\\" else 1
    return min(j + 1, n)


class _Regole:
    """Come si riconoscono commenti, testi e parole chiave in un linguaggio."""

    def __init__(self, lingua: str):
        parole, self.commenti, altre = LINGUAGGI[lingua]
        maiuscole = lingua in ("sql", "dockerfile")  # parole chiave senza distinzione di maiuscole
        self.chiave = {p.upper() for p in parole.split()} if maiuscole else set(parole.split())
        self.maiuscole = maiuscole
        self.virgolette = ("'", '"', *altre)
        self.blocchi = lingua in _COMMENTI_A_BLOCCO
        self.apice_e_testo = lingua != "rust"  # in Rust 'a e' una durata, non un testo

    def e_chiave(self, parola: str) -> bool:
        return (parola.upper() if self.maiuscole else parola) in self.chiave


def _pezzo(testo: str, i: int, r: _Regole) -> tuple[str, int]:
    """Il pezzo di riga che comincia in i, gia' in HTML, e dove comincia il successivo."""
    n, ch = len(testo), testo[i]
    if any(testo.startswith(c, i) for c in r.commenti):
        return f"<s>{escape(testo[i:])}</s>", n
    if r.blocchi and testo.startswith("/*", i):
        fine = testo.find("*/", i + 2)
        fine = n if fine < 0 else fine + 2
        return f"<s>{escape(testo[i:fine])}</s>", fine
    if ch in r.virgolette and (ch != "'" or r.apice_e_testo):
        j = _virgolette(testo, i)
        return f"<i>{escape(testo[i:j])}</i>", j
    m = _PAROLA.match(testo, i)
    if m:
        parola = m.group(0)
        return (f"<b>{escape(parola)}</b>" if r.e_chiave(parola) else escape(parola)), m.end()
    m = _NUMERO.match(testo, i)
    if m and (i == 0 or not (testo[i - 1].isalnum() or testo[i - 1] == "_")):
        return f"<u>{m.group(0)}</u>", m.end()
    return escape(ch), i + 1


def riga(testo: str, lingua: str) -> str:
    """Una riga di codice in HTML. Per tenere piccoli i report con migliaia di risultati si usano i tag piu' corti,
    ridisegnati dal CSS dentro .code: <b> parola chiave, <i> testo tra virgolette, <u> numero, <s> commento."""
    if lingua not in LINGUAGGI:
        return escape(testo)
    r = _Regole(lingua)
    out: list[str] = []
    i = 0
    while i < len(testo):
        pezzo, i = _pezzo(testo, i, r)
        out.append(pezzo)
    return "".join(out)


def blocco(righe: list[str], lingua: str, numeri: list[int] | None = None, evidenziata: int | None = None) -> str:
    """Un blocco <pre> con le righe colorate; con `numeri` mostra il numero di riga, `evidenziata` e' quella del
    risultato."""
    parti = []
    for k, testo in enumerate(righe):
        num = numeri[k] if numeri else None
        prefisso = f"<q>{num:>5}</q>  " if num is not None else ""  # <q>: il numero di riga
        testo_html = prefisso + riga(testo, lingua)
        parti.append(f"<span class='hl'>{testo_html}</span>" if num is not None and num == evidenziata else testo_html)
    return "<pre class='code'>" + "\n".join(parti) + "</pre>"


CSS = (".code b{color:#c4b5fd;font-weight:600}.code i{color:#86efac;font-style:normal}"
       ".code u{color:#fcd34d;text-decoration:none}.code s{color:#94a3b8;font-style:italic;text-decoration:none}"
       ".code q{color:#64748b;user-select:none;quotes:none}.code q::before,.code q::after{content:none}")
