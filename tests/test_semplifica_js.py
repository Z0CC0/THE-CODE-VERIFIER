"""semplifica su JavaScript e TypeScript: le forme che scattano, quelle simili che non devono, e la prova che il «dopo»
fa lo stesso del «prima». La prova si fa con Node e solo sul codice scritto (o composto) in questo file. Senza Node o
senza @babel/parser questi collaudi si saltano.
"""

from __future__ import annotations

import itertools
import json

import pytest

from tcv.runner import run, which
from tcv.semplificazioni import js
from tcv.semplificazioni.base import CHECK, SAFE
from tcv.tools.flow_js import parser_dir, parser_version


@pytest.fixture
def leggi(tmp_path, strumenti_veri):
    """leggi({"a.js": testo}, minimo) -> Letto."""
    node = which("node")
    if not node or parser_version() is None:
        pytest.skip("servono Node.js e @babel/parser (tcv setup --only flow-js)")
    radice, lavoro = tmp_path / "codice", tmp_path / "lavoro"
    lavoro.mkdir()

    def _leggi(file: dict[str, str], minimo: int = 3, limite: int = 120):
        for rel, testo in file.items():
            (radice / rel).parent.mkdir(parents=True, exist_ok=True)
            (radice / rel).write_text(testo, encoding="utf-8", newline="\n")
        return js.leggi(node, parser_dir(), radice, sorted(file), limite, minimo, lavoro, 120)

    return _leggi


def _riscritto(testo: str, p) -> str:
    righe = testo.split("\n")
    righe[p.inizio - 1:p.fine] = p.dopo.split("\n")
    return "\n".join(righe)


# ---------------------------------------------------------------- prima e dopo, eseguiti con Node
BANCO = """
const { inspect } = require("node:util");
const { funzioni, ingressi } = JSON.parse(require("node:fs").readFileSync(process.argv[2], "utf8"));
const segnate = [];
const segna = (v) => { segnate.push(v); return v; };
const crea = (codice) => new Function("segna", codice + "; return f;")(segna);
const legge = ingressi.map((x) => new Function("return " + x));
const vede = (x) => inspect(x, { depth: 6 });
const esito = (f, crea) => {
  segnate.length = 0;
  const dati = crea();
  let r;
  try { r = vede(f(...dati)); } catch (e) { r = "errore " + e.name; }
  return [r, vede(segnate), vede(dati)].join(" | ");
};
const diversi = [];
funzioni.forEach(([prima, dopo], i) => {
  const a = crea(prima), b = crea(dopo);
  legge.forEach((dati, j) => {
    const x = esito(a, dati), y = esito(b, dati);
    if (x !== y) diversi.push([i, ingressi[j], x, y]);
  });
});
console.log(JSON.stringify(diversi));
"""


def _diversi(cartella, coppie: list[tuple[str, str]], ingressi: list[str]) -> list:
    """[indice della coppia, ingresso, esito di prima, esito di dopo] dove i due non coincidono."""
    banco, dati = cartella / "banco.cjs", cartella / "dati.json"
    banco.write_text(BANCO, encoding="utf-8")
    dati.write_text(json.dumps({"funzioni": coppie, "ingressi": ingressi}), encoding="utf-8")
    res = run([str(which("node")), str(banco), str(dati)], timeout=120)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


TESTE = {"for (const v of Array.from(voci)) {": [], "for (const v of Object.values(voci)) {": [],
         "for (const [i, v] of Array.from(voci).entries()) {": [],
         "for (const v of [...voci]) {": ["const w = v;"], "for (const v of voci.slice()) {": ["if (v === null) continue;"]}
CONDIZIONI = ["", "v", "!v", "v !== null && v > 1", "v === 1 || !v", "segna(v)", "!(v && v !== 2)", "v === cercato"]
ELEMENTI = ["v", "v * 2", "[v, 1]", "segna(v)", "String(v)", "v ? 1 : 0", "{ a: v }"]
AZIONI = {
    "vero": ([], ["return true;"], ["return false;"]),
    "falso": ([], ["return false;"], ["return true;"]),
    "primo": ([], ["return v;"], ["return undefined;"]),
    "primo-o-nullo": ([], ["return v;"], ["return null;"]),
    "segnale": (["let out = false;"], ["out = true;", "break;"], ["return [out, cercato];"]),
    "lista": (["const out = [];"], ["out.push(@);"], ["return out;"]),
    "lista-usata": (["const out = [];"], ["out.push(@);"], ["segna(out.length);", "return out;"]),
    "insieme": (["const out = new Set();"], ["out.add(@);"], ["return out;"]),
    "mappa": (["const out = new Map();"], ["out.set(v, @);"], ["return out;"]),
    "conta": (["let out = 0;"], ["out++;"], ["return out;"]),
    "testo": (['let out = "";'], ["out += `${v};`;"], ["return out;"]),
}
INGRESSI = [f"[{voci}, {cercato}]" for voci in (
    "[]", "[null]", "[undefined, 1]", "[0]", "[3, 3, 1]", "[0, 2, 2, 5]", '["", "ab", "ab"]', "[[1], 2, {}]", "[1, null, 3]",
    "[NaN, 1, true, false]", "null", '"aba"', "{ a: 1, b: 0 }", "[-1, 4, 4, 7, 0, 2, 9]") for cercato in ("1", "null", '"a"')]


def _componi(testa: str, condizione: str, elemento: str, azione: str, salta: bool) -> str:
    prima, dentro, fine = AZIONI[azione]
    azioni = [r.replace("@", elemento) for r in dentro]
    if condizione and salta:
        azioni = [f"if (!({condizione})) continue;", *azioni]
    elif condizione:
        azioni = [f"if ({condizione}) {{", *("  " + r for r in azioni), "}"]
    corpo = [*TESTE[testa], *azioni]
    righe = ["function f(voci, cercato) {", *("  " + r for r in prima), "  " + testa, *("    " + r for r in corpo), "  }"]
    return "\n".join([*righe, *("  " + r for r in fine), "}"]) + "\n"


def test_ogni_riscrittura_sicura_da_lo_stesso(tmp_path, leggi):
    """Migliaia di cicli composti: dove il livello e' `safe`, risultato, eccezione e ordine delle chiamate uguali."""
    funzioni: dict[str, list[str]] = {f"{a}.js": [] for a in AZIONI}
    for azione, testa, condizione, elemento, salta in itertools.product(AZIONI, TESTE, CONDIZIONI, ELEMENTI, (False, True)):
        if "@" not in "".join(AZIONI[azione][1]) and elemento != "v" or salta and not condizione:
            continue
        funzioni[f"{azione}.js"].append(_componi(testa, condizione, elemento, azione, salta))
    letto = leggi({rel: "".join(f) for rel, f in funzioni.items()}, 1)
    assert not letto.non_letti
    coppie, provate = [], {}
    for rel, tutte in funzioni.items():
        proposte = [p for p in letto.proposte.get(rel, []) if p.livello == SAFE]
        provate[rel[:-3]] = len(proposte)
        inizio = 0
        for f in tutte:
            fine = inizio + f.count("\n")
            for p in proposte:
                if inizio < p.inizio <= fine:
                    p.inizio, p.fine = p.inizio - inizio, p.fine - inizio
                    coppie.append((f, _riscritto(f, p)))
                    break
            inizio = fine
    assert len(coppie) == sum(provate.values()) and provate.pop("primo-o-nullo") == 0  # `find` risponde undefined
    assert min(provate.values()) >= 8, provate
    diversi = _diversi(tmp_path, coppie, INGRESSI)
    assert not diversi, f"{len(diversi)} diversi: {diversi[0]}\n{coppie[diversi[0][0]][0]}\n{coppie[diversi[0][0]][1]}"


# ---------------------------------------------------------------- i casi scritti a mano
# (nome, regola, livello, codice, ingressi uguali, ingresso diverso o None)
CASI = [
    ("some su un elenco qualunque", "any-all", CHECK, """
function f(voci) {
  for (const v of voci) {
    if (v > 3) {
      return true;
    }
  }
  return false;
}
""", ["[[]]", "[[1, 4]]", "[[1]]", "[null]", "[[NaN, null, 9]]"], "[new Set([1, 9])]"),
    ("segnale senza break", "any-all", CHECK, """
function f(dati) {
  let trovato = false;
  for (const v of Object.values(dati)) {
    if (segna(v) > 3) {
      trovato = true;
    }
  }
  return trovato;
}
""", ["[{}]", "[{ a: 1 }]", "[{ a: 1, b: 7 }]"], "[{ a: 7, b: 1 }]"),
    ("ciclo per indice", "comprehension", SAFE, """
function f(testo) {
  const parti = testo.split(",");
  const out = [];
  for (let i = 0; i < parti.length; i++) {
    const p = parti[i].trim();
    if (p) {
      out.push(p.toUpperCase());
    }
  }
  return out;
}
""", ['[""]', '["a, b,,c"]', '[" "]', "[null]"], None),
    ("il primo con null di riserva", "first-match", SAFE, """
function f(testo) {
  let scelta = null;
  for (const p of testo.split(" ")) {
    if (p.length > 2) {
      scelta = p;
      break;
    }
  }
  return scelta;
}
""", ['[""]', '["a bcd efgh"]', '["a b"]'], None),
    ("il primo, che puo' essere null", "first-match", CHECK, """
function f(voci) {
  let scelta = "riserva";
  for (const v of voci.map(segna)) {
    if (v !== 0) {
      scelta = v;
      break;
    }
  }
  return scelta;
}
""", ["[[]]", "[[0, 0]]", "[[0, 5, 6]]"], "[[0, null, 3]]"),
    ("il primo, null o corto", "first-match", CHECK, """
function f(voci) {
  for (const v of voci.map(segna)) {
    if (v === null || v.length < 2) {
      return v;
    }
  }
  return "niente";
}
""", ['[["abc"]]', '[["abc", "a"]]', "[[]]"], '[["abc", null]]'),
    ("il primo, saltando i vuoti", "first-match", SAFE, """
function f(voci) {
  for (const v of voci.map(segna)) {
    if (!v || v.length < 2) continue;
    return v;
  }
  return null;
}
""", ['[["", null, "abc"]]', "[[null]]", '[["a"]]'], None),
    ("senza doppioni", "stdlib", SAFE, """
function f(testo) {
  const viste = new Set();
  const out = [];
  for (const p of testo.split(" ")) {
    if (viste.has(p)) continue;
    viste.add(p);
    out.push(p);
  }
  return out;
}
""", ['[""]', '["a b a c b"]', "[null]"], None),
    ("switch di soli valori", "lookup-table", CHECK, """
function f(k) {
  switch (k) {
    case "a":
      return 1;
    case "b":
    case "c":
      return 2;
    case "d-e":
      return 3;
    case "f":
      return 4;
    default:
      return 0;
  }
}
""", ['["a"]', '["c"]', '["d-e"]', '["z"]', "[null]", "[undefined]", "[1]"], '["constructor"]'),
    ("if di soli valori", "lookup-table", CHECK, """
function f(k) {
  if (k === "a") return "uno";
  if (k === "b") return "due";
  if (k === "c") return "tre";
  if (k === "d") return "quattro";
  if (k === "e") return "cinque";
  return "altro";
}
""", ['["a"]', '["e"]', '[""]', "[null]"], '["toString"]'),
    ("lista letta da una funzione piu' in basso", "comprehension", CHECK, """
function f(testo) {
  const presi = [];
  for (const p of testo.split(" ")) {
    if (posto(p)) {
      presi.push(p);
    }
  }
  function posto(p) {
    return p && presi.length < 2;
  }
  return presi;
}
""", ['[""]'], '["a b c d"]'),
    ("segnale letto da una funzione piu' in basso", "any-all", CHECK, """
function f(testo) {
  let trovato = false;
  for (const p of testo.split(" ")) {
    if (guarda(p)) {
      trovato = true;
      break;
    }
  }
  function guarda(p) {
    return p !== "" && !trovato;
  }
  return trovato;
}
""", ['[""]'], '["a b"]'),
    ("lista del file letta da un'altra funzione", "comprehension", CHECK, """
const presi = [];
function posto(p) {
  return p && presi.length < 2;
}
function f(testo) {
  for (const p of testo.split(" ")) {
    if (posto(p)) {
      presi.push(p);
    }
  }
  return presi;
}
""", ['[""]'], '["a b c d"]'),
    ("lista riempita a meta' in un try", "comprehension", CHECK, """
function f(voci) {
  const presi = [0];
  try {
    for (const v of [...voci]) {
      if (v) {
        presi.push(v.nome.length);
      }
    }
  } catch {
    presi.push(-1);
  }
  return presi;
}
""", ["[[]]", '[[{"nome": "a"}]]'], '[[{"nome": "a"}, {"altro": 1}]]'),
    ("funzione che la legge solo dopo", "any-all", SAFE, """
function f(testo) {
  let trovato = false;
  for (const p of testo.split(" ")) {
    if (p.startsWith("a")) {
      trovato = true;
      break;
    }
  }
  const dice = () => (trovato ? "si" : "no");
  return dice();
}
""", ['[""]', '["b a"]', '["b"]', "[null]"], None),
    ("istruzioni ripetute", "repeated-lines", SAFE, """
function f(m) {
  m.set("a", 1);
  m.set("b", 2);
  m.set("c", 3);
  m.set("d", 4);
  m.set("e", 5);
  m.set("f", 6);
  return m;
}
""", ["[new Map()]", "[null]", '[new Map([["c", 0]])]'], None),
]


@pytest.mark.parametrize("caso", CASI, ids=[c[0] for c in CASI])
def test_i_casi_scritti_a_mano(tmp_path, leggi, caso):
    _nome, regola, livello, codice, uguali, diverso = caso
    codice = codice.strip("\n") + "\n"
    proposte = leggi({"a.js": codice}).proposte["a.js"]
    assert [p.regola for p in proposte] == [regola]
    p = proposte[0]
    assert p.livello == livello and (p.rischio is None) == (livello == SAFE) and p.risparmio >= 3
    coppia = [(codice, _riscritto(codice, p))]
    assert not _diversi(tmp_path, coppia, uguali), p.dopo
    if diverso:
        assert _diversi(tmp_path, coppia, [diverso]), f"il rischio non si vede: {p.rischio}\n{p.dopo}"


def test_promessa_attorno_a_una_promessa(leggi):
    letto = leggi({"a.js": """export function f(u) {
  return new Promise((resolve, reject) => {
    fetch(u)
      .then((r) => resolve(r))
      .catch((e) => reject(e));
  });
}
"""})
    p, = letto.proposte["a.js"]
    assert (p.regola, p.livello, p.dopo.strip()) == ("promise-wrapper", CHECK, "return fetch(u);")
    assert (p.inizio, p.fine, p.risparmio) == (2, 6, 4)


@pytest.mark.parametrize("codice", [
    # la risposta non e' solo vero o falso
    "function f(a) {\n  for (const x of a) {\n    if (x) {\n      salva(x);\n      return true;\n    }\n  }\n  return false;\n}\n",
    # await dentro il ciclo: `some` non aspetta
    "async function f(a) {\n  for (const x of a) {\n    if (await va(x)) {\n      return true;\n    }\n  }\n  return false;\n}\n",
    # for await
    "async function f(a) {\n  for await (const x of a) {\n    if (x) {\n      return true;\n    }\n  }\n  return false;\n}\n",
    # l'indice serve ad altro
    "function f(a) {\n  const o = [];\n  for (let i = 0; i < a.length; i++) {\n    if (i % 2) {\n      o.push(a[i]);\n    }\n  }\n  return o;\n}\n",
    # il commento spiega un caso: non si perde
    "function f(a) {\n  for (const x of a) {\n    // i vecchi non hanno la data\n    if (x.d) {\n      return true;\n    }\n  }\n"
    "  return false;\n}\n",
    # tre confronti soli: non e' una tabella
    'function f(k) {\n  if (k === "a") return 1;\n  if (k === "b") return 2;\n  if (k === "c") return 3;\n  return 0;\n}\n',
    # una risposta calcolata: nella tabella si calcolerebbero tutte
    'function f(k) {\n  switch (k) {\n    case "a": return uno();\n    case "b": return due();\n    case "c": return tre();\n'
    '    case "d": return quattro();\n    default: return 0;\n  }\n}\n',
    # la promessa fa altro oltre a passare il risultato
    "function f(u) {\n  return new Promise((ok, no) => {\n    fetch(u)\n      .then((r) => { conta(r); ok(r); })\n"
    "      .catch((e) => no(e));\n  });\n}\n",
    # due sole righe in meno
    "function f(a) {\n  const o = [];\n  for (const x of a) o.push(x);\n  return o;\n}\n",
])
def test_le_forme_simili_non_scattano(leggi, codice):
    letto = leggi({"a.js": codice})
    trovate = letto.proposte.get("a.js", [])
    assert not letto.non_letti
    # Con un commento si puo' proporre solo se il commento resta nel «dopo»
    assert all("// i vecchi" in codice and "// i vecchi non hanno la data" in p.dopo for p in trovate), [p.dopo for p in trovate]


def test_typescript_e_file_che_non_si_legge(leggi):
    letto = leggi({"a.ts": """export function f(voci: string[]): string[] {
  const out: string[] = [];
  for (const v of voci) {
    if (v.length > 1) {
      out.push(v.trim());
    }
  }
  return out;
}
""", "rotto.js": "function (\n"})
    p, = letto.proposte["a.ts"]
    assert p.regola == "comprehension" and p.dopo.strip() == "return voci.filter((v) => v.length > 1).map((v) => v.trim());"
    assert letto.non_letti == ["rotto.js"]
    assert p.livello == SAFE  # la lunghezza non dice di che tipo e' il valore: il compilatore non ha di che lamentarsi


@pytest.mark.parametrize("salta, dopo, tipi", [
    ("usati.has(v)", "return voci.filter((v) => !usati.has(v)).map((v) => v.trim());", False),
    ("!v || usati.has(v)", "return voci.filter((v) => v && !usati.has(v)).map((v) => v.trim());", True),
    ("v === null", "return voci.filter((v) => v !== null).map((v) => v.trim());", True),
])
def test_typescript_con_la_condizione_che_salta(leggi, salta, dopo, tipi):
    letto = leggi({"a.ts": f"""export function f(voci: string[], usati: Set<string>) {{
  const out = [];
  for (const v of voci) {{
    if ({salta}) continue;
    out.push(v.trim());
  }}
  return out;
}}
"""})
    assert not letto.non_letti
    p, = letto.proposte["a.ts"]
    assert p.dopo.strip() == dopo and ("TypeScript" in (p.rischio or "")) == tipi


def test_il_rischio_dice_tutto_cio_che_va_controllato(leggi):
    """Tre cose possono cambiare: si dicono tutte e tre, in italiano e in inglese, non solo la prima."""
    letto = leggi({"a.ts": """export function f(voci: Elenco, out: string[]) {
  for (const v of voci) {
    const nome = leggi(v);
    if (valido(nome) && nome !== null) {
      out.push(nome);
    }
  }
}
"""})
    p, = letto.proposte["a.ts"]
    assert p.livello == CHECK and p.dopo.strip().startswith("out.push(...voci.map((v) => leggi(v)).filter(")
    for pezzo in ("`voci` e' un array", "uno per uno", "TypeScript", "numero massimo di argomenti"):
        assert pezzo in p.rischio
    for pezzo in ("`voci` is an array", "one by one", "TypeScript"):
        assert pezzo in p.rischio.en
