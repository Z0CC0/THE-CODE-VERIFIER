// THE CODE VERIFIER, strumento semplifica: legge file JavaScript e TypeScript con @babel/parser e scrive, per ogni
// file, i blocchi che si possono riscrivere piu' corti e l'impronta delle funzioni (per trovare quelle gemelle).
// Il codice letto non viene mai eseguito.
//
// Uso: node semplifica-js.mjs <cartella con node_modules/@babel/parser> <elenco.json> <uscita.jsonl>
// elenco.json: {limite, file: [[percorso relativo, percorso assoluto]]}
//
// Una riga JSON per file: {p, c: [cambi], f: [funzioni], i: [percorsi importati], t: "esm" | "cjs" | "script"}.
// Un cambio: {r regola, a prima riga, b ultima riga, d il «dopo», u righe solo unite, m [messaggio, dati],
// k [[rischio, dati]]}. I testi per chi legge stanno in Python (semplificazioni/js.py), nelle due lingue.

import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";

const [, , cartella, elenco, uscita] = process.argv;
const { parse } = createRequire(join(cartella, "package.json"))("@babel/parser");
const { limite: LIMITE, file: FILE } = JSON.parse(readFileSync(elenco, "utf8"));  // tcv: ignore[tcv-js-external-to-path] percorsi scritti da TCV

const MIN_CASI = 4;        // rami di una catena, perche' la tabella si legga meglio
const MIN_RIPETUTE = 5;    // istruzioni di fila uguali tranne i valori
const MAX_COLONNE = 3;
const MAX_LOGICI = 3;      // && e || in una condizione sola
const RIGHE_IN_MEZZO = 8;  // fra `const out = []` e il ciclo
const MIN_ISTRUZIONI = 5;  // per le gemelle
const MIN_PEZZI = 72;
const COMANDO = /\b(?:eslint|prettier-ignore|biome-ignore|istanbul|c8|noinspection|nosemgrep|webpack\w+)\b|@ts-|\btcv\s*:/i;
const SALTA = new Set(["loc", "extra", "start", "end", "errors", "leadingComments", "trailingComments", "innerComments"]);

class NonSiPuo extends Error {}
const no = () => { throw new NonSiPuo(); };

let testo, righe, commenti, frecciaNuda;

// ---------------------------------------------------------------- l'albero
function figli(n) {
  const out = [];
  for (const k in n) {
    if (SALTA.has(k)) continue;
    const v = n[k];
    if (Array.isArray(v)) { for (const x of v) if (x && x.type) out.push(x); } else if (v && v.type) out.push(v);
  }
  return out;
}

function* tutti(n) {
  const pila = [n];
  while (pila.length) {
    const x = pila.pop();
    yield x;
    pila.push(...figli(x).reverse());
  }
}

const eFunzione = (n) => /^(?:Function(?:Declaration|Expression)|ArrowFunctionExpression|ObjectMethod|Class(?:Private)?Method)$/.test(n.type);
const istruzioni = (s) => (!s ? [] : s.type === "BlockStatement" ? s.body : [s]);
const trova = (n, prova) => { for (const x of tutti(n)) if (prova(x)) return x; return null; };
const nomina = (n, nome) => !!trova(n, (x) => (x.type === "Identifier" || x.type === "JSXIdentifier") && x.name === nome);
const quante = (n, nome) => { let c = 0; for (const x of tutti(n)) if (x.type === "Identifier" && x.name === nome) c++; return c; };

function valoreFisso(n) {
  if (!n) return false;
  if (n.type === "UnaryExpression") return n.operator === "-" && n.argument.type === "NumericLiteral";
  if (n.type === "TemplateLiteral") return n.expressions.length === 0;
  return ["StringLiteral", "NumericLiteral", "BooleanLiteral", "NullLiteral", "BigIntLiteral"].includes(n.type);
}

const eNome = (n, nome) => !!n && n.type === "Identifier" && (nome === undefined || n.name === nome);
const nullo = (n) => !n || n.type === "NullLiteral" || eNome(n, "undefined");

// ---------------------------------------------------------------- i testi
// Un'espressione viaggia come {t: testo su una riga, n: nodo}; `cambi` mette altri testi al posto di alcuni nodi.
function suUnaRiga(s) {
  if (!s.includes("\n")) return s;
  let out = "";
  for (const r of s.split("\n").map((x) => x.trim())) {
    if (!r) continue;
    const attaccato = !out || /[([]$/.test(out) || /^[)\].?]/.test(r) && !/^\?\s/.test(r);
    if (/^[)\]}]/.test(r)) out = out.replace(/,$/, "");
    out += attaccato ? r : " " + r;
  }
  return out;
}

function espr(n, st) {
  // un'espressione che assegna ha un effetto: dentro un filter o un map non se lo aspetta nessuno
  if (trova(n, (x) => ["AwaitExpression", "YieldExpression", "AssignmentExpression", "UpdateExpression"].includes(x.type))) no();
  if (n.loc.start.line !== n.loc.end.line) {
    if (trova(n, (x) => x.type === "TemplateElement" && x.loc.start.line !== x.loc.end.line || x.type === "JSXText")) no();
    if (commenti.some((c) => c.start >= n.start && c.end <= n.end)) no();
    st.unite += n.loc.end.line - n.loc.start.line;
  }
  let da = n.start, out = "";
  const dentro = [...tutti(n)].filter((x) => st.cambi.has(x)).sort((a, b) => a.start - b.start);
  for (const x of dentro) {
    const e = st.cambi.get(x);
    out += testo.slice(da, x.start) + (x === n ? e.t : atomo(e));
    da = x.end;
  }
  return { t: suUnaRiga(out + testo.slice(da, n.end)), n: dentro.length === 1 && dentro[0] === n ? st.cambi.get(n).n : n };
}

// quanto lega: 0 sequenza, assegnamento, freccia, ternario; 1 ?? e ||; 2 &&; 3 confronti e conti; 4 il resto
function forza(n) {
  if (["SequenceExpression", "AssignmentExpression", "ArrowFunctionExpression", "ConditionalExpression", "FunctionExpression",
    "ObjectExpression", "TSAsExpression", "TSSatisfiesExpression", "SpreadElement"].includes(n.type)) return 0;
  if (n.type === "LogicalExpression") return n.operator === "&&" ? 2 : 1;
  if (n.type === "BinaryExpression" || n.type === "UnaryExpression") return 3;
  return 4;
}
const con = (e, minima) => (forza(e.n) >= minima ? e.t : `(${e.t})`);
const atomo = (e) => con(e, 4);

const CONTRARI = { "===": "!==", "!==": "===", "==": "!=", "!=": "==" };
const girabile = (n) => n.type === "UnaryExpression" && n.operator === "!" || n.type === "BinaryExpression" && n.operator in CONTRARI;

// `!e` come lo scriverebbe una persona. Solo per condizioni: `!!x` diventa `x`.
function negata(e) {
  const n = e.n;
  if (e.composta) return { t: `!(${e.t})`, n: { type: "UnaryExpression", operator: "!" }, composta: 1 };
  const parte = (m) => ({ t: suUnaRiga(testo.slice(m.start, m.end)), n: m });
  const intatta = e.t === suUnaRiga(testo.slice(n.start, n.end));
  if (intatta && n.type === "UnaryExpression" && n.operator === "!") return parte(n.argument);
  if (intatta && n.type === "BinaryExpression" && n.operator in CONTRARI) {
    const s = parte(n.left), d = parte(n.right);
    return { t: `${con(s, 3)} ${CONTRARI[n.operator]} ${con(d, 3)}`, n: { type: "BinaryExpression", operator: CONTRARI[n.operator] }, composta: 1 };
  }
  if (intatta && n.type === "LogicalExpression" && n.operator !== "??" && (girabile(n.left) || girabile(n.right))) {
    return unite(n.operator === "||" ? "&&" : "||", [negata(parte(n.left)), negata(parte(n.right))]);
  }
  return { t: "!" + atomo(e), n: { type: "UnaryExpression", operator: "!" }, composta: 1 };
}

function unite(op, parti) {
  if (parti.length === 1) return parti[0];
  return { t: parti.map((p) => con(p, op === "&&" ? 2 : 1.5)).join(` ${op} `), n: { type: "LogicalExpression", operator: op }, composta: 1 };
}

const freccia = (st, corpo) => {
  const p = st.bersaglio;
  if (corpo.t === p.t && corpo.condizione) return "Boolean";
  const tonda = p.t.startsWith("{") || p.t.startsWith("[") || !frecciaNuda;
  return `${tonda ? `(${p.t})` : p.t} => ${corpo.n.type === "ObjectExpression" ? `(${corpo.t})` : con(corpo, 0.5)}`;
};

function logici(t) {
  return (t.match(/&&|\|\||\?\?/g) || []).length;
}

function leggibile(...espressioni) {
  for (const e of espressioni) {
    if (logici(e.t) > MAX_LOGICI || (e.t.match(/\s\?\s/g) || []).length > 1 || /=>|\bfunction\b/.test(e.t)) no();
  }
}

// ---------------------------------------------------------------- i cicli
// {bersaglio, sorgente, cond, finale, cambi, unite, passaggio}: `for (const x of y)` letto come in Python (py_giro.py)
function giro(ciclo) {
  const st = { cambi: new Map(), unite: 0, cond: null, passaggio: null };
  if (ciclo.type === "ForOfStatement") {
    if (ciclo.await || ciclo.left.type !== "VariableDeclaration" || ciclo.left.kind === "var") no();
    const id = ciclo.left.declarations[0].id;
    st.bersaglio = { t: suUnaRiga(testo.slice(id.start, id.end)), n: id };
    st.sorgente = espr(ciclo.right, st);
    st.corpo = istruzioni(ciclo.body);
  } else {
    perIndice(ciclo, st);
  }
  const condizioni = [];
  passi(st, st.corpo, condizioni);
  if (condizioni.length) {
    st.cond = unite("&&", condizioni);
    leggibile(st.cond);
  }
  return st;
}

// `for (let i = 0; i < a.length; i++)` dove `i` serve solo a leggere a[i]
function perIndice(ciclo, st) {
  const { init, test, update, body } = ciclo;
  const d = init && init.type === "VariableDeclaration" && init.kind === "let" && init.declarations.length === 1 && init.declarations[0];
  const i = d && eNome(d.id) && d.init && d.init.type === "NumericLiteral" && d.init.value === 0 && d.id.name;
  const lista = i && test && test.type === "BinaryExpression" && test.operator === "<" && eNome(test.left, i)
    && test.right.type === "MemberExpression" && !test.right.computed && eNome(test.right.property, "length") && test.right.object;
  if (!lista || !eNome(lista) || !update || update.type !== "UpdateExpression" || update.operator !== "++") no();
  const voci = [...tutti(body)].filter((x) => x.type === "MemberExpression" && x.computed && eNome(x.object, lista.name) && eNome(x.property, i));
  if (!voci.length || quante(body, i) !== voci.length || quante(body, lista.name) !== voci.length) no();
  st.corpo = istruzioni(body);
  const primo = st.corpo[0];
  const dato = primo.type === "VariableDeclaration" && primo.declarations.length === 1 && voci.includes(primo.declarations[0].init);
  if (dato && voci.length === 1 && primo.kind === "const") {
    const id = primo.declarations[0].id;
    st.bersaglio = { t: suUnaRiga(testo.slice(id.start, id.end)), n: id };
    st.corpo = st.corpo.slice(1);
  } else {
    const nome = ["x", "item", "el"].find((x) => !nomina(body, x));
    if (!nome) no();
    const n = { type: "Identifier", name: nome };
    st.bersaglio = { t: nome, n };
    for (const v of voci) st.cambi.set(v, { t: nome, n });
  }
  st.sorgente = { t: lista.name, n: lista };
}

function passi(st, corpo, condizioni) {
  for (let i = 0; i < corpo.length; i++) {
    const s = corpo[i], resto = corpo.slice(i + 1);
    if (s.type === "IfStatement" && !s.alternate) {
      const dentro = istruzioni(s.consequent);
      if (dentro.length === 1 && dentro[0].type === "ContinueStatement" && !dentro[0].label && resto.length) {
        condizioni.push(negata(espr(s.test, st)));
        continue;
      }
      if (!resto.length) {
        condizioni.push(espr(s.test, st));
        passi(st, dentro, condizioni);
        return;
      }
    }
    if (resto.length && s.type === "VariableDeclaration" && s.kind === "const" && s.declarations.length === 1) {
      sciogli(st, s.declarations[0], resto, condizioni);
      continue;
    }
    st.finale = corpo.slice(i);
    return;
  }
  no();
}

const nomiLegati = (p) => [...tutti(p)].filter((x) => x.type === "Identifier").map((x) => x.name);

// `const y = f(x)`: usata una volta sola e subito, il valore va li'; se da li' in poi si usa solo `y`, la lista passa
// prima da `.map((x) => f(x))`
function sciogli(st, d, resto, condizioni) {
  if (!d.init) no();
  const valore = espr(d.init, st);
  leggibile(valore);
  if (eNome(d.id)) {
    const letture = resto.flatMap((r) => [...tutti(r)].filter((x) => eNome(x, d.id.name) && !soloChiave(r, x)));
    if (!letture.length) no();
    if (letture.length === 1 && subito(resto[0], letture[0])) {
      st.cambi.set(letture[0], valore);
      return;
    }
  }
  const nuovi = nomiLegati(st.bersaglio.n);
  if (st.passaggio || condizioni.length || resto.some((r) => nuovi.some((n) => nomina(r, n)))) no();
  st.passaggio = { bersaglio: st.bersaglio, valore };
  st.bersaglio = { t: suUnaRiga(testo.slice(d.id.start, d.id.end)), n: d.id };
}

// `y` in `{ y: 1 }` e in `a.y` non legge la variabile
function soloChiave(radice, nodo) {
  return !!trova(radice, (x) => (x.type === "MemberExpression" || x.type === "OptionalMemberExpression") && !x.computed && x.property === nodo
    || x.type === "ObjectProperty" && !x.computed && !x.shorthand && x.key === nodo);
}

const SEMPLICI = new Set(["Identifier", "MemberExpression", "OptionalMemberExpression", "StringLiteral", "NumericLiteral", "BooleanLiteral",
  "NullLiteral", "ThisExpression", "Super"]);
const semplice = (n) => [...tutti(n)].every((x) => SEMPLICI.has(x.type));

// la prossima istruzione legge quella variabile prima di fare altro, e sempre
function subito(s, nodo) {
  const e = s.type === "IfStatement" ? s.test : s.type === "ReturnStatement" ? s.argument : s.type === "ExpressionStatement" ? s.expression
    : s.type === "VariableDeclaration" ? s.declarations[0].init : null;
  let n = e;
  while (n && n !== nodo) {
    if (n.type === "ArrowFunctionExpression" || n.type === "FunctionExpression") return false;
    if (n.type === "ObjectProperty" && n.shorthand) return false;
    const parti = n.type === "LogicalExpression" ? [n.left] : n.type === "ConditionalExpression" ? [n.test] : figli(n);
    const giusta = parti.findIndex((p) => trova(p, (x) => x === nodo));
    if (giusta < 0 || !parti.slice(0, giusta).every(semplice)) return false;
    n = parti[giusta];
  }
  return n === nodo;
}

// ---------------------------------------------------------------- che cosa e' la sorgente
const DA_ARRAY = new Set(["map", "filter", "slice", "concat", "sort", "flat", "flatMap", "split", "reverse", "toSorted", "readdirSync"]);
const ANCHE_TESTO = new Set(["slice", "concat"]);  // li hanno anche i testi: conta su che cosa si chiamano
const NON_ARRAY = new Set(["entries", "values", "keys", "matchAll"]);

// "si'" se e' di sicuro un array, "giro" se e' di sicuro un iteratore, un Set o una Map, "" se non si sa
function eArray(n, ambito) {
  if (n.type === "ArrayExpression") return "si'";
  if (n.type === "TSAsExpression" || n.type === "TSNonNullExpression" || n.type === "ParenthesizedExpression") return eArray(n.expression, ambito);
  if (n.type === "CallExpression" && n.callee.type === "MemberExpression" && !n.callee.computed) {
    const { object, property } = n.callee;
    if (eNome(object, "Object") && ["keys", "values", "entries"].includes(property.name)) return "si'";
    if (eNome(object, "Array")) return "si'";
    if (!DA_ARRAY.has(property.name)) return NON_ARRAY.has(property.name) ? "giro" : "";
    const suo = eArray(object, ambito);
    return suo === "giro" || ANCHE_TESTO.has(property.name) ? suo : "si'";
  }
  if (n.type === "CallExpression" && eNome(n.callee, "readdirSync")) return "si'";
  if (n.type === "NewExpression" && eNome(n.callee) && ["Set", "Map"].includes(n.callee.name)) return "giro";
  if (!eNome(n)) return "";
  while (ambito.sopra && !ambito.dichiarati.has(n.name)) ambito = ambito.sopra;
  const note = ambito.dichiarati.get(n.name);
  if (!note || note.length !== 1 || note[0].cambia) return "";
  const { tipo, valore } = note[0];
  if (tipo) return /(\[\]|^(?:Readonly)?Array<.*>)$/.test(tipo) ? "si'" : /^(?:Readonly)?(?:Set|Map)</.test(tipo) ? "giro" : "";
  return valore && !eNome(valore) ? eArray(valore, ambito) : "";
}

// la lista su cui chiamare some, find, filter...: com'e' se e' un array, aperta con [...x] se non lo e'
function lista(st, ambito) {
  // `for (const [a, b] of x)` di solito scorre una Map: [...x] va bene per tutto cio' che si scorre
  const che = eArray(st.sorgente.n, ambito) || (st.bersaglio.n.type === "ArrayPattern" ? "giro" : "");
  const nuda = che === "giro" ? `[...${st.sorgente.t}]` : atomo(st.sorgente);
  const base = st.passaggio ? [nuda, `.map(${freccia({ bersaglio: st.passaggio.bersaglio }, st.passaggio.valore)})`] : [nuda];
  return { base, rischi: che ? [] : [["array", { nome: st.sorgente.t }]] };
}

const PURI = new Set(["includes", "startsWith", "endsWith", "indexOf", "trim", "toLowerCase", "toUpperCase", "slice", "split", "join", "replace",
  "has", "get", "isArray", "toString", "match", "test", "hasOwn", "keys", "values", "entries", "padStart", "padEnd", "toFixed", "round", "floor",
  "Number", "String", "Boolean", "parseInt", "parseFloat", "charAt", "charCodeAt", "min", "max", "abs"]);
function senzaEffetti(...nodi) {
  return !nodi.some((n) => n && n.loc && trova(n, (x) => ["AssignmentExpression", "UpdateExpression", "NewExpression", "TaggedTemplateExpression"].includes(x.type)
    || (x.type === "CallExpression" || x.type === "OptionalCallExpression") && !PURI.has(eNome(x.callee) ? x.callee.name : (x.callee.property || {}).name)));
}

// ---------------------------------------------------------------- impaginare
function rientro(s) {
  const r = righe[s.loc.start.line - 1];
  const spazi = r.slice(0, r.length - r.trimStart().length);
  return s.loc.start.column === spazi.length ? spazi : no();
}

// `testa` + catena di chiamate + coda, su una riga o con una chiamata per riga
function catena(sp, testa, pezzi, coda, unita) {
  const una = sp + testa + pezzi.join("") + coda;
  if (una.length <= LIMITE) return una;
  const [prima, ...altre] = pezzi;
  if (altre.length < 2 || testa.endsWith("(") || testa.endsWith("...")) no(); // dentro un'altra chiamata, a capo si legge male
  const out = [sp + testa + prima, ...altre.map((p) => sp + unita + p)];
  out[out.length - 1] += coda;
  return out.some((r) => r.length > LIMITE) ? no() : out.join("\n");
}

function cambio(regola, tolti, inMezzo, dopo, unite_, messaggio, rischi) {
  const primo = tolti[0], ultimo = tolti[tolti.length - 1];
  const a = primo.loc.start.line, b = ultimo.loc.end.line;
  const sp = rientro(primo);
  const coda = righe[b - 1].slice(ultimo.loc.end.column).trim();
  if (coda && !coda.startsWith("//")) no();
  const fuori = (x, y) => {
    const qui = commenti.filter((c) => c.loc.start.line >= x && c.loc.end.line <= y);
    if (qui.some((c) => COMANDO.test(c.value))) no();
    return qui.flatMap((c) => testo.slice(c.start, c.end).split("\n").map((r, i) => sp + (i ? " " : "") + r.trim()));
  };
  let sopra;
  if (inMezzo.length) {
    const fine = inMezzo[inMezzo.length - 1].loc.end.line;
    if (inMezzo[0].loc.start.line <= primo.loc.end.line) no();
    sopra = [...fuori(a, primo.loc.end.line), ...righe.slice(primo.loc.end.line, fine), ...fuori(fine + 1, b)];
  } else {
    sopra = fuori(a, b);
  }
  return { r: regola, a, b, d: [...sopra, dopo].join("\n"), u: unite_, m: messaggio, k: rischi };
}

// `;` se le istruzioni tolte finivano cosi'
const puntoEVirgola = (tolti) => (tolti.some((t) => trova(t, (x) => /^(?:Return|Expression|Break)Statement$/.test(x.type) && testo[x.end - 1] === ";")) ? ";" : "");
const fineRiga = (s) => (testo[s.end - 1] === ";" ? ";" : "");

// `let x = valore` prima del ciclo, anche qualche riga piu' su se in mezzo nessuno nomina `x`
function iniziale(blocco, i, nome) {
  for (let j = i - 1; j >= 0; j--) {
    const s = blocco[j];
    if (s.type === "VariableDeclaration" && s.declarations.length === 1 && eNome(s.declarations[0].id, nome)) {
      if (s.kind === "var" || blocco[i].loc.start.line - s.loc.end.line - 1 > RIGHE_IN_MEZZO) return null;
      return { j, s, valore: s.declarations[0].init, id: s.declarations[0].id };
    }
    if (nomina(s, nome)) return null;
  }
  return null;
}

// il testo prima del valore: resta `let` solo se il nome cambia ancora dopo
function testaDi(primo, ambito) {
  const { s, id } = primo;
  const cambia = (ambito.scritti.get(id.name) || []).some((n) => n.start < s.start || n.start > primo.fine);
  return `${cambia ? "let" : "const"} ${suUnaRiga(testo.slice(id.start, id.end))} = `;
}

const inTry = (ambito, s, nome) => ambito.prove.some((t) => t.block.start <= s.start && s.end <= t.block.end
  && [...(ambito.usi.get(nome) || [])].some((n) => n.start < t.block.start || n.start > t.block.end));

// Il rischio che un'altra funzione legga `nome` mentre il ciclo lo riempie: il ciclo chiama qualcosa che puo' arrivare a
// lei. Se il «dopo» dichiara il nome, in quel momento non esiste ancora e leggerlo e' un errore.
function riletto(p, nome, dichiarato) {
  const { ambito, ciclo } = p;
  const altra = (x) => ["CallExpression", "OptionalCallExpression", "NewExpression", "TaggedTemplateExpression", "AwaitExpression"].includes(x.type)
    && !(x.callee && x.callee.object && eNome(x.callee.object, nome)) && !senzaEffetti(x);
  if (!trova(ciclo, altra)) return [];
  let dove = ambito;
  while (!dichiarato && dove.sopra) dove = dove.sopra; // la variabile puo' essere di una funzione piu' in alto, o del file
  const sua = (f, n) => f.start <= n.start && n.end <= f.end && !(f.start <= ciclo.start && ciclo.end <= f.end);
  const letto = (dove.usi.get(nome) || []).some((n) => dove.funzioni.some((f) => sua(f, n) && !legati(f).has(nome)));
  return letto ? [[dichiarato ? "altri-nuovo" : "altri", { nome }]] : [];
}

// ---------------------------------------------------------------- le forme dei cicli
function guardaCiclo(ambito, blocco, i) {
  const ciclo = blocco[i], st = giro(ciclo), f = st.finale;
  const unita = /^\t/.test(rientro(ciclo)) || righe.some((r) => r.startsWith("\t")) ? "\t" : unitaDi();
  const p = { ambito, blocco, i, ciclo, st, f, unita, sp: rientro(ciclo), dopo: blocco[i + 1] };
  if (f.length === 1 && f[0].type === "ReturnStatement") return conReturn(p);
  return conSegnale(p) || conDoppioni(p) || conRaccolta(p) || conConto(p);
}

let unitaFile = null;
function unitaDi() {
  if (unitaFile === null) {
    const r = righe.find((x) => /^ +\S/.test(x) && !/^ +\*/.test(x));
    unitaFile = r ? r.match(/^ +/)[0] : "  ";
  }
  return unitaFile;
}

const bool = (n, v) => !!n && n.type === "BooleanLiteral" && (v === undefined || n.value === v);

function veroFalso(p, testa, vero, tolti, inMezzo, coda, ferma, variabile) {
  const { st, ambito } = p;
  if (!st.cond || st.passaggio) no();
  const { base, rischi } = lista(st, ambito);
  const n = st.cond.n;
  let metodo = vero ? "some" : "every", corpo = vero ? st.cond : negata(st.cond), chiamata = null;
  if (vero && !rischi.length && n.type === "BinaryExpression" && n.operator === "===" && n.left && eNome(st.bersaglio.n)) {
    const [s, d] = eNome(n.left, st.bersaglio.n.name) ? [n.left, n.right] : [n.right, n.left];
    if (eNome(s, st.bersaglio.n.name) && d.type === "StringLiteral") {
      metodo = "includes";
      chiamata = `.includes(${testo.slice(d.start, d.end)})`;
    }
  }
  if (!vero && corpo.t.startsWith("!(")) {
    corpo = st.cond;
    metodo = "some";
    testa += "!";
  }
  chiamata = chiamata || `.${metodo}(${freccia(st, corpo)})`;
  if (!ferma && !senzaEffetti(...condizioniDi(p.ciclo))) rischi.push(["ferma", { funzione: metodo, sorgente: st.sorgente.t }]);
  if (variabile && inTry(ambito, p.ciclo, variabile)) rischi.push(["meta", { nome: variabile }]);
  if (variabile) rischi.push(...riletto(p, variabile, true));
  return cambio("any-all", tolti, inMezzo, catena(p.sp, testa, [...base, chiamata], coda, p.unita), st.unite, ["vero-falso", { funzione: metodo }], rischi);
}

const condizioniDi = (ciclo) => [...tutti(ciclo.body)].filter((x) => x.type === "IfStatement").map((x) => x.test);

// Un campo di `nome` si legge di sicuro quando la condizione si calcola, o quando risulta vera (o falsa): allora `nome`
// non e' ne' null ne' undefined. `v === null || v.x` non basta: e' vera anche senza leggere v.x.
function legge(n, nome) {
  if (!n || /Function/.test(n.type) || n.type.startsWith("Optional")) return false;
  if (n.type === "MemberExpression" && eNome(n.object, nome)) return true;
  if (n.type === "LogicalExpression") return legge(n.left, nome);
  if (n.type === "ConditionalExpression") return legge(n.test, nome);
  return figli(n).some((x) => legge(x, nome));
}

function leggeSe(n, nome, vera) {
  if (n.type === "UnaryExpression" && n.operator === "!") return leggeSe(n.argument, nome, !vera);
  if (n.type === "LogicalExpression" && n.operator === (vera ? "&&" : "||")) return leggeSe(n.left, nome, vera) || leggeSe(n.right, nome, vera);
  return legge(n, nome);
}

function maiNullo(ciclo, nome) {
  return [...tutti(ciclo.body)].some((s) => {
    if (s.type !== "IfStatement") return false;
    const salta = s.consequent.type === "ContinueStatement" || (s.consequent.type === "BlockStatement" && s.consequent.body[0]?.type === "ContinueStatement");
    return leggeSe(s.test, nome, !salta);
  });
}

function conReturn(p) {
  const { st, f, dopo, ambito, blocco, ciclo } = p;
  const valore = f[0].argument;
  let riserva = null, tolti = [ciclo];
  if (dopo && dopo.type === "ReturnStatement") {
    riserva = dopo.argument;
    tolti = [ciclo, dopo];
  } else if (dopo || blocco !== ambito.corpo) {
    return null;
  }
  if (ambito.generatore) return null;
  const coda = fineRiga(tolti[tolti.length - 1]) || fineRiga(f[0]);
  if (bool(valore) && bool(riserva) && valore.value !== riserva.value) {
    return veroFalso(p, "return ", valore.value, tolti, [], coda, true, "");
  }
  return primo(p, "return ", valore, riserva, tolti, [], coda, "");
}

function primo(p, testa, valore, riserva, tolti, inMezzo, coda, variabile) {
  const { st, ambito } = p;
  if (!st.cond || st.passaggio || !eNome(valore) || !eNome(st.bersaglio.n, valore.name)) return null;
  if (!nullo(riserva) && !valoreFisso(riserva)) return null;
  const { base, rischi } = lista(st, ambito);
  const pieno = maiNullo(p.ciclo, valore.name);
  const vuoto = !riserva || eNome(riserva, "undefined");
  const altro = vuoto ? "" : ` ?? ${testo.slice(riserva.start, riserva.end)}`;
  if (!vuoto && !pieno) rischi.push(["nullo", { nome: valore.name }]);
  if (variabile && inTry(ambito, p.ciclo, variabile)) rischi.push(["meta", { nome: variabile }]);
  if (variabile) rischi.push(...riletto(p, variabile, true));
  return cambio("first-match", tolti, inMezzo, catena(p.sp, testa, [...base, `.find(${freccia(st, st.cond)})`], altro + coda, p.unita), st.unite,
    ["primo", {}], rischi);
}

function conSegnale(p) {
  const { st, f, blocco, i, ciclo, ambito } = p;
  const ferma = f.length === 2 && f[1].type === "BreakStatement" && !f[1].label;
  const e = (f.length === 1 || ferma) && f[0].type === "ExpressionStatement" ? f[0].expression : null;
  if (!e || e.type !== "AssignmentExpression" || e.operator !== "=" || !eNome(e.left) || !st.cond) return null;
  const nome = e.left.name, primo_ = iniziale(blocco, i, nome);
  if (!primo_ || quante(ciclo, nome) !== 1) return null;
  primo_.fine = ciclo.end;
  const tolti = [primo_.s, ciclo], inMezzo = blocco.slice(primo_.j + 1, i), coda = fineRiga(primo_.s), testa = testaDi(primo_, ambito);
  if (bool(e.right) && bool(primo_.valore) && e.right.value !== primo_.valore.value) {
    return veroFalso(p, testa, e.right.value, tolti, inMezzo, coda, ferma, nome);
  }
  return ferma ? primo(p, testa, e.right, primo_.valore, tolti, inMezzo, coda, nome) : null;
}

// La condizione dice anche di che tipo e' il valore (non e' null, e' un testo...): TypeScript lo sa solo dentro l'`if`.
function guardaIlTipo(n) {
  if (n.type === "LogicalExpression") return guardaIlTipo(n.left) || guardaIlTipo(n.right);
  if (n.type === "UnaryExpression" && n.operator === "!") return guardaIlTipo(n.argument);
  if (n.type === "BinaryExpression") {
    return ["instanceof", "in"].includes(n.operator) || /^[!=]==?$/.test(n.operator)
      && [n.left, n.right].some((x) => nullo(x) || x.type === "UnaryExpression" && x.operator === "typeof");
  }
  if (n.type === "CallExpression") return /^is[A-Z]/.test(eNome(n.callee) ? n.callee.name : (n.callee.property || {}).name || "");
  return ["Identifier", "MemberExpression", "OptionalMemberExpression"].includes(n.type);
}

// {nome, metodo, valori}: out.push(x), s.add(x), m.set(k, v), o[k] = v
function messo(s) {
  const e = s.type === "ExpressionStatement" ? s.expression : null;
  if (!e) return null;
  if (e.type === "CallExpression" && e.callee.type === "MemberExpression" && !e.callee.computed && eNome(e.callee.object)
      && !e.arguments.some((a) => a.type === "SpreadElement")) {
    const metodo = e.callee.property.name;
    if ({ push: 1, add: 1, set: 2 }[metodo] === e.arguments.length) return { nome: e.callee.object.name, metodo, valori: e.arguments };
  }
  if (e.type === "AssignmentExpression" && e.operator === "=" && e.left.type === "MemberExpression" && e.left.computed && eNome(e.left.object)) {
    return { nome: e.left.object.name, metodo: "[]", valori: [e.left.property, e.right] };
  }
  return null;
}

function vuoto(n) {
  if (!n) return "";
  if (n.type === "ArrayExpression" && !n.elements.length) return "push";
  if (n.type === "ObjectExpression" && !n.properties.length) return "[]";
  if (n.type === "NewExpression" && !n.arguments.length && eNome(n.callee)) return { Set: "add", Map: "set" }[n.callee.name] || "";
  return "";
}

function conRaccolta(p) {
  const { st, f, blocco, i, ciclo, ambito, dopo, sp } = p;
  const m = f.length === 1 ? messo(f[0]) : null;
  if (!m || quante(ciclo, m.nome) !== 1) return null;
  const valori = m.valori.map((v) => espr(v, st));
  leggibile(...valori);
  const primo_ = iniziale(blocco, i, m.nome);
  const nuova = primo_ && vuoto(primo_.valore) === m.metodo;
  if (!nuova && m.metodo !== "push") return null;
  const { base, rischi } = lista(st, ambito);
  const pezzi = [...base];
  if (st.cond) pezzi.push(`.filter(${freccia(st, { ...st.cond, condizione: 1 })})`);
  const stesso = valori.length === 1 && valori[0].t === st.bersaglio.t && eNome(st.bersaglio.n);
  if (!stesso) {
    const corpo = valori.length === 2 ? { t: `[${valori[0].t}, ${valori[1].t}]`, n: { type: "ArrayExpression" } } : valori[0];
    pezzi.push(`.map(${freccia(st, corpo)})`);
  } else if (pezzi.length === 1) {
    if (st.sorgente.t !== pezzi[0]) pezzi[0] = st.sorgente.t; // una copia: [...x]
    pezzi[0] = m.metodo === "push" ? `[...${pezzi[0]}]` : pezzi[0];
  }
  const passi = [st.passaggio ? [st.passaggio.valore.n] : [], condizioniDi(ciclo), m.valori]; // map, filter, map
  if (passi.filter((nodi) => !senzaEffetti(...nodi)).length > 1) rischi.push(["ordine", {}]);
  if (/\.[mc]?tsx?$/i.test(ambito.rel) && condizioniDi(ciclo).some(guardaIlTipo)) rischi.push(["tipi", {}]);
  const generici = nuova && primo_.valore.typeParameters ? testo.slice(primo_.valore.typeParameters.start, primo_.valore.typeParameters.end) : "";
  const involucro = { push: ["", ""], add: [`new Set${generici}(`, ")"], set: [`new Map${generici}(`, ")"], "[]": ["Object.fromEntries(", ")"] }[m.metodo];
  if (!nuova) {
    const testoNuovo = catena(sp, `${m.nome}.push(...`, pezzi, `)${fineRiga(f[0])}`, p.unita);
    return cambio("comprehension", [ciclo], [], testoNuovo, st.unite, ["aggiunge", { nome: m.nome }],
      [...rischi, ...(inTry(ambito, ciclo, m.nome) ? [["meta", { nome: m.nome }]] : []), ...riletto(p, m.nome, false), ["molti", {}]]);
  }
  primo_.fine = ciclo.end;
  let tolti = [primo_.s, ciclo], testa = testaDi(primo_, ambito), coda = fineRiga(primo_.s);
  const inMezzo = blocco.slice(primo_.j + 1, i);
  const ultimo = dopo && dopo.type === "ReturnStatement" && eNome(dopo.argument, m.nome) && !inMezzo.length
    && ambito.usi.get(m.nome).filter((n) => n.start < primo_.s.start || n.start > dopo.end).length === 0;
  if (ultimo) {
    tolti = [primo_.s, ciclo, dopo];
    testa = "return ";
    coda = fineRiga(dopo);
  } else if (inTry(ambito, ciclo, m.nome)) {
    rischi.push(["meta", { nome: m.nome }]);
  }
  if (!ultimo) rischi.push(...riletto(p, m.nome, true));
  return cambio("comprehension", tolti, inMezzo, catena(sp, testa + involucro[0], pezzi, involucro[1] + coda, p.unita), st.unite,
    ["raccolta", { cosa: m.metodo }], rischi);
}

// `if (!visti.has(x)) { visti.add(x); out.push(x); }` -> `[...new Set(y)]`
function conDoppioni(p) {
  const { st, f, blocco, i, ciclo, ambito, dopo, sp } = p;
  const messi = f.map(messo);
  if (!st.cond || st.passaggio || !eNome(st.bersaglio.n) || messi.length > 2 || messi.some((m) => !m)) return null;
  const x = st.bersaglio.n.name;
  const out = messi.find((m) => m.metodo === "push"), segno = messi.find((m) => m.metodo === "add") || out;
  if (!out || messi.length === 2 && segno === out || messi.some((m) => !eNome(m.valori[0], x))) return null;
  const atteso = segno === out ? `!${out.nome}.includes(${x})` : `!${segno.nome}.has(${x})`;
  if (st.cond.t !== atteso) return null;
  const primi = [iniziale(blocco, i, out.nome), iniziale(blocco, i, segno.nome)];
  if (primi.some((q) => !q) || vuoto(primi[0].valore) !== "push" || segno !== out && vuoto(primi[1].valore) !== "add") return null;
  const j = Math.min(primi[0].j, primi[1].j);
  if (i - j !== (segno === out ? 1 : 2)) return null;
  const dentro = (n) => n.start >= blocco[j].start && n.end <= ciclo.end;
  if (segno !== out && !ambito.usi.get(segno.nome).every(dentro)) return null;
  primi[0].fine = ciclo.end;
  let tolti = [...blocco.slice(j, i), ciclo], testa = testaDi(primi[0], ambito), coda = fineRiga(primi[0].s);
  if (dopo && dopo.type === "ReturnStatement" && eNome(dopo.argument, out.nome)) {
    tolti = [...tolti, dopo];
    testa = "return ";
  }
  return cambio("stdlib", tolti, [], catena(sp, testa, [`[...new Set(${st.sorgente.t})]`], coda, p.unita), st.unite, ["doppioni", {}], []);
}

// `let n = 0; ... n++` -> `.filter(...).length`; `s += testo` -> `.map(...).join("")`
function conConto(p) {
  const { st, f, blocco, i, ciclo, ambito, sp } = p;
  const e = f.length === 1 && f[0].type === "ExpressionStatement" ? f[0].expression : null;
  if (!e) return null;
  const uno = e.type === "UpdateExpression" && e.operator === "++" || e.type === "AssignmentExpression" && e.operator === "+="
    && e.right.type === "NumericLiteral" && e.right.value === 1;
  const x = e.type === "UpdateExpression" ? e.argument : e.left;
  if (!eNome(x) || e.type === "AssignmentExpression" && e.operator !== "+=") return null;
  const primo_ = iniziale(blocco, i, x.name);
  if (!primo_ || !primo_.valore || quante(ciclo, x.name) !== 1) return null;
  primo_.fine = ciclo.end;
  const { base, rischi } = lista(st, ambito);
  const pezzi = st.cond ? [...base, `.filter(${freccia(st, st.cond)})`] : [...base];
  const v = primo_.valore;
  let che;
  if (uno && v.type === "NumericLiteral" && v.value === 0 && st.cond) {
    pezzi[pezzi.length - 1] += ".length";
    che = "conta";
  } else if (v.type === "StringLiteral" && !v.value && e.type === "AssignmentExpression" && ["TemplateLiteral", "StringLiteral"].includes(e.right.type)) {
    const corpo = espr(e.right, st);
    leggibile(corpo);
    pezzi.push(`.map(${freccia(st, corpo)}).join("")`);
    che = "testo";
  } else {
    return null;
  }
  if (inTry(ambito, ciclo, x.name)) rischi.push(["meta", { nome: x.name }]);
  rischi.push(...riletto(p, x.name, true));
  return cambio("sum-count", [primo_.s, ciclo], blocco.slice(primo_.j + 1, i),
    catena(sp, testaDi(primo_, ambito), pezzi, fineRiga(primo_.s), p.unita), st.unite, ["conto", { cosa: che }], rischi);
}

// ---------------------------------------------------------------- catena di confronti o switch -> tabella
function risposta(corpo) {
  const b = corpo.filter((s, i) => !(s.type === "BreakStatement" && !s.label && i === corpo.length - 1));
  if (b.length !== 1) return null;
  if (b[0].type === "ReturnStatement" && b[0].argument) return { nome: "", v: b[0].argument };
  const e = b[0].type === "ExpressionStatement" ? b[0].expression : null;
  return e && e.type === "AssignmentExpression" && e.operator === "=" && eNome(e.left) ? { nome: e.left.name, v: e.right } : null;
}

const fisso = (v) => valoreFisso(v) && v.type !== "NullLiteral" || eNome(v) && v.name !== "undefined" && /^[A-Z]/.test(v.name)
  || v.type === "MemberExpression" && !v.computed && eNome(v.object) && /^[A-Z]/.test(v.object.name);

function daSwitch(s) {
  const casi = [];
  let riserva = null, nome = null, attesa = [];
  for (const c of s.cases) {
    if (c.test) attesa.push(c.test); else attesa.push(null);
    if (!c.consequent.length) continue;
    const r = risposta(c.consequent.length === 1 ? istruzioni(c.consequent[0]) : c.consequent);
    if (!r || nome !== null && nome !== r.nome) return null;
    nome = r.nome;
    if (nome && !c.consequent.some((x) => x.type === "BreakStatement") && c !== s.cases[s.cases.length - 1]) return null;
    for (const k of attesa) if (k) casi.push([k, r.v]); else riserva = r.v;
    if (attesa.includes(null) && attesa.length > 1) casi.splice(casi.length - attesa.length + 1); // gli altri fanno come il default
    attesa = [];
  }
  return attesa.length || nome === null ? null : { soggetto: s.discriminant, casi, riserva, nome };
}

function daIf(blocco, i) {
  const casi = [], tolti = [];
  let soggetto = null, nome = null, riserva = null, chiusa = false;
  for (let j = i; j < blocco.length && !chiusa; j++) {
    let s = blocco[j];
    const ramo = [];
    while (s && s.type === "IfStatement") {
      const t = s.test, r = risposta(istruzioni(s.consequent));
      if (!r || t.type !== "BinaryExpression" || t.operator !== "===" || !valoreFisso(t.right) || nome !== null && nome !== r.nome) break;
      const che = testo.slice(t.left.start, t.left.end);
      if (soggetto && testo.slice(soggetto.start, soggetto.end) !== che) break;
      soggetto = soggetto || t.left;
      nome = r.nome;
      ramo.push([t.right, r.v]);
      s = s.alternate;
      if (!s) { s = null; break; }
    }
    if (!ramo.length) break;
    if (s) {
      const r = s.type === "IfStatement" ? null : risposta(istruzioni(s));
      if (!r || r.nome !== nome) return null;
      riserva = r.v;
      chiusa = true;
    }
    casi.push(...ramo);
    tolti.push(blocco[j]);
    if (nome) break;
  }
  return casi.length ? { soggetto, casi, riserva, nome, tolti } : null;
}

function guardaTabella(ambito, blocco, i) {
  const s = blocco[i];
  const sopra = i && s.type === "IfStatement" && blocco[i - 1].type === "IfStatement" ? daIf(blocco, i - 1) : null;
  if (sopra && sopra.tolti.includes(s)) return null;  // la catena comincia prima: si dice intera, dal suo inizio
  const c = s.type === "SwitchStatement" ? daSwitch(s) : daIf(blocco, i);
  if (!c || c.casi.length < MIN_CASI || !semplice(c.soggetto)) return null;
  let tolti = c.tolti || [s], riserva = c.riserva, testa = "return ";
  const dopo = blocco[i + tolti.length];
  if (c.nome) {
    const primo_ = i && iniziale(blocco, i, c.nome);
    if (!primo_ || primo_.j !== i - 1 || primo_.valore && riserva === null && !valoreFisso(primo_.valore)) return null;
    riserva = riserva || primo_.valore;
    primo_.fine = tolti[tolti.length - 1].end;
    tolti = [primo_.s, ...tolti];
    testa = testaDi(primo_, ambito);
  } else if (riserva === null) {
    if (dopo && dopo.type === "ReturnStatement") {
      riserva = dopo.argument;
      tolti = [...tolti, dopo];
    } else if (dopo || blocco !== ambito.corpo) {
      return null;
    }
  }
  const chiavi = c.casi.map(([k]) => k.type + ":" + (k.value === undefined ? testo.slice(k.start, k.end) : k.value));
  if (new Set(chiavi).size !== chiavi.length || c.casi.some(([k, v]) => !["StringLiteral", "NumericLiteral"].includes(k.type) || !fisso(v))) return null;
  if (riserva && !valoreFisso(riserva) && !eNome(riserva)) return null;
  const st = { cambi: new Map(), unite: 0 };
  const voci = c.casi.map(([k, v]) => `${k.type === "StringLiteral" && /^[A-Za-z_$][\w$]*$/.test(k.value) ? k.value : testo.slice(k.start, k.end)}: ${espr(v, st).t}`);
  const sp = rientro(tolti[0]), chi = espr(c.soggetto, st).t;
  const coda = `}[${chi}]${riserva && !eNome(riserva, "undefined") ? ` ?? ${testo.slice(riserva.start, riserva.end)}` : ""}${puntoEVirgola(tolti)}`;
  const una = `${sp}${testa}{ ${voci.join(", ")} ${coda}`;
  const d = una.length <= Math.min(LIMITE, 100) ? una : [`${sp}${testa}{`, ...voci.map((v) => `${sp}${unitaDi()}${v},`), sp + coda].join("\n");
  if (d.split("\n").some((r) => r.length > LIMITE)) return null;
  return cambio("lookup-table", tolti, [], d, st.unite, ["tabella", { n: c.casi.length }], [["chiavi", { nome: chi }]]);
}

// ---------------------------------------------------------------- istruzioni ripetute -> ciclo
function valori(n, out = []) {
  for (const x of figli(n)) {
    if (["StringLiteral", "NumericLiteral", "BooleanLiteral"].includes(x.type)) out.push(x);
    else if (x.type !== "TemplateLiteral" && !eFunzione(x)) valori(x, out);
  }
  return out;
}

function forma(s) {
  let out = "", da = s.start;
  for (const v of valori(s)) {
    out += testo.slice(da, v.start) + "\u0000" + v.type;
    da = v.end;
  }
  return (out + testo.slice(da, s.end)).replace(/\s+/g, " ").replace(/;$/, "");
}

function guardaRipetute(ambito, blocco, i) {
  const s = blocco[i];
  const adatta = (x) => x.type === "ExpressionStatement" && x.expression.type === "CallExpression" && !trova(x, eFunzione)
    && !trova(x, (y) => y.type === "AwaitExpression" || y.type === "YieldExpression");
  if (!adatta(s)) return null;
  const f = forma(s), fila = [s];
  if (i && adatta(blocco[i - 1]) && forma(blocco[i - 1]) === f) return null;  // la fila comincia prima
  for (let j = i + 1; j < blocco.length && adatta(blocco[j]) && forma(blocco[j]) === f; j++) fila.push(blocco[j]);
  if (fila.length < MIN_RIPETUTE) return null;
  const tab = fila.map((x) => valori(x));
  const gruppi = new Map();
  tab[0].forEach((_, k) => {
    const colonna = tab.map((r) => testo.slice(r[k].start, r[k].end));
    if (new Set(colonna).size > 1) gruppi.set(colonna.join("\u0000"), [...(gruppi.get(colonna.join("\u0000")) || []), k]);
  });
  const g = [...gruppi.values()];
  if (!g.length || g.length > MAX_COLONNE) return null;
  const nomi = (g.length === 1 ? ["value"] : ["name", "value", "extra"]).slice(0, g.length);
  if (nomi.some((n) => ambito.usi.has(n))) return null;
  const st = { cambi: new Map(), unite: 0 };
  g.forEach((posti, k) => posti.forEach((x) => st.cambi.set(tab[0][x], { t: nomi[k], n: { type: "Identifier", name: nomi[k] } })));
  const sp = rientro(s), corpo = espr(s.expression, st).t + fineRiga(s);
  const riga = (r) => { const v = g.map((x) => testo.slice(r[x[0]].start, r[x[0]].end)); return g.length === 1 ? v[0] : `[${v.join(", ")}]`; };
  const testa = `${sp}for (const ${g.length === 1 ? nomi[0] : `[${nomi.join(", ")}]`} of [`;
  const una = `${testa}${tab.map(riga).join(", ")}]) {`;
  const su = sp + unitaDi();
  const d = una.length <= LIMITE ? [una, su + corpo, `${sp}}`] : [testa, ...tab.map((r) => `${su}${riga(r)},`), `${sp}]) {`, su + corpo, `${sp}}`];
  if (d.some((r) => r.length > LIMITE)) return null;
  return cambio("repeated-lines", fila, [], d.join("\n"), 0, ["ripetute", { n: fila.length }], []);
}

// ---------------------------------------------------------------- new Promise attorno a una promessa che c'e' gia'
const passa = (f, nome) => eNome(f, nome) || !!f && f.type === "ArrowFunctionExpression" && f.params.length === 1 && eNome(f.params[0])
  && (() => {
    const c = f.body.type === "BlockStatement" ? (f.body.body.length === 1 ? f.body.body[0].expression || f.body.body[0].argument : null) : f.body;
    return !!c && c.type === "CallExpression" && eNome(c.callee, nome) && c.arguments.length === 1 && eNome(c.arguments[0], f.params[0].name);
  })();

// la promessa dentro `new Promise((resolve, reject) => { p.then(resolve).catch(reject); })`, o null
function promessaDentro(n) {
  if (!n || n.type !== "NewExpression" || !eNome(n.callee, "Promise") || n.arguments.length !== 1) return null;
  const f = n.arguments[0];
  if (f.type !== "ArrowFunctionExpression" || f.params.length !== 2 || !f.params.every((p) => eNome(p))) return null;
  const [si, giu] = f.params.map((p) => p.name);
  const e = f.body.type === "BlockStatement" ? (f.body.body.length === 1 ? f.body.body[0].expression : null) : f.body;
  const chiamata = (x, metodo) => x && x.type === "CallExpression" && x.callee.type === "MemberExpression" && eNome(x.callee.property, metodo);
  let p = null;
  if (chiamata(e, "then") && e.arguments.length === 2 && passa(e.arguments[0], si) && passa(e.arguments[1], giu)) p = e.callee.object;
  if (chiamata(e, "catch") && passa(e.arguments[0], giu) && chiamata(e.callee.object, "then") && e.callee.object.arguments.length === 1
      && passa(e.callee.object.arguments[0], si)) p = e.callee.object.callee.object;
  return p && !nomina(p, si) && !nomina(p, giu) ? p : null;
}

function guardaPromessa(ambito, blocco, i) {
  const s = blocco[i];
  const d = s.type === "VariableDeclaration" && s.declarations.length === 1 ? s.declarations[0].init : s.type === "ReturnStatement" ? s.argument : null;
  const nuova = d && d.type === "AwaitExpression" ? d.argument : d;
  const p = promessaDentro(nuova);
  if (!p) return null;
  const st = { cambi: new Map(), unite: 0 };
  const dopo = rientro(s) + testo.slice(s.start, nuova.start) + espr(p, st).t + testo.slice(nuova.end, s.end);
  if (dopo.includes("\n") || dopo.length > LIMITE) return null;
  return cambio("promise-wrapper", [s], [], dopo, st.unite, ["promessa", {}], [["promessa", {}]]);
}

// ---------------------------------------------------------------- guardare tutto un file
const GUARDA = { ForOfStatement: [guardaCiclo], ForStatement: [guardaCiclo], SwitchStatement: [guardaTabella], IfStatement: [guardaTabella],
  ExpressionStatement: [guardaRipetute], ReturnStatement: [guardaPromessa], VariableDeclaration: [guardaPromessa] };

// una funzione (o il file) con cio' che serve sapere dei suoi nomi, funzioni annidate comprese
function ambitoDi(rel, f, corpo, sopra = null) {
  const a = { rel, corpo, sopra, generatore: !!f.generator, usi: new Map(), scritti: new Map(), dichiarati: new Map(), prove: [], funzioni: [] };
  const aggiungi = (mappa, k, v) => (mappa.get(k) || mappa.set(k, []).get(k)).push(v);
  const tipo = (id) => (id.typeAnnotation ? testo.slice(id.typeAnnotation.typeAnnotation.start, id.typeAnnotation.typeAnnotation.end).replace(/^readonly\s+/, "") : "");
  for (const p of f.params || []) if (eNome(p)) aggiungi(a.dichiarati, p.name, { tipo: tipo(p), valore: null });
  for (const n of tutti(f)) {
    if (n !== f && eFunzione(n)) a.funzioni.push(n);
    if (n.type === "Identifier") aggiungi(a.usi, n.name, n);
    else if (n.type === "AssignmentExpression" && eNome(n.left)) aggiungi(a.scritti, n.left.name, n);
    else if (n.type === "UpdateExpression" && eNome(n.argument)) aggiungi(a.scritti, n.argument.name, n);
    else if (n.type === "VariableDeclarator" && eNome(n.id)) aggiungi(a.dichiarati, n.id.name, { tipo: tipo(n.id), valore: n.init });
    else if (n.type === "TryStatement") a.prove.push(n);
    else if (eFunzione(n) && n !== f) for (const p of n.params) for (const x of nomiLegati(p)) aggiungi(a.dichiarati, x, { tipo: "", valore: null });
  }
  for (const [nome, note] of a.dichiarati) for (const x of note) x.cambia = a.scritti.has(nome);
  return a;
}

function cambi(rel, albero) {
  const out = [];
  const visita = (n, ambito) => {
    if (eFunzione(n)) ambito = ambitoDi(rel, n, n.body.type === "BlockStatement" ? n.body.body : [], ambito);
    const blocco = n.type === "Program" || n.type === "BlockStatement" || n.type === "StaticBlock" ? n.body : n.type === "SwitchCase" ? n.consequent : null;
    if (blocco) {
      blocco.forEach((s, i) => {
        for (const guarda of GUARDA[s.type] || []) {
          try {
            const c = guarda(ambito, blocco, i);
            if (c) out.push(c);
          } catch (e) {
            if (!(e instanceof NonSiPuo)) throw e;
          }
        }
      });
    }
    for (const f of figli(n)) visita(f, ambito);
  };
  const tutto = ambitoDi(rel, albero.program, []);
  // dei nomi in cima al file si guarda la dichiarazione solo se e' li': quelle dentro le funzioni sono di altre variabili
  const inCima = new Set(albero.program.body.flatMap((s) => (s.declaration || s).declarations || []).map((d) => d.init));
  for (const [nome, note] of tutto.dichiarati) {
    const sue = note.filter((x) => x.valore && inCima.has(x.valore));
    if (sue.length) tutto.dichiarati.set(nome, sue); else tutto.dichiarati.delete(nome);
  }
  visita(albero.program, tutto);
  return out;
}

// ---------------------------------------------------------------- impronta delle funzioni
const TIPI = /^(?:TS(?!AsExpression|NonNullExpression|SatisfiesExpression|InstantiationExpression|ParameterProperty)|TypeAnnotation)/;
const SOLO_VALORE = new Set(["TSAsExpression", "TSNonNullExpression", "TSSatisfiesExpression", "TSInstantiationExpression", "ParenthesizedExpression"]);

function legati(f) {
  const out = new Set();
  const lega = (p) => { for (const x of tutti(p)) if (x.type === "Identifier") out.add(x.name); };
  for (const n of tutti(f)) {
    if (eFunzione(n)) {
      n.params.forEach(lega);
      if (n !== f && n.id) out.add(n.id.name);
    } else if (n.type === "VariableDeclarator") lega(n.id);
    else if (n.type === "CatchClause" && n.param) lega(n.param);
    else if (n.type === "ClassDeclaration" && n.id) out.add(n.id.name);
  }
  return out;
}

const chiaveDi = (k) => (k ? (k.type === "PrivateName" ? "#" + k.id.name : k.name || String(k.value === undefined ? "" : k.value)) : "");

function impronta(f, nome) {
  const locali = legati(f), numeri = new Map(), pezzi = [], valori_ = [], liberi = new Set();
  let quanteIstruzioni = 0;
  const id = (x) => {
    if (locali.has(x)) {
      if (!numeri.has(x)) numeri.set(x, numeri.size);
      return "v" + numeri.get(x);
    }
    if (x === nome) return "io";
    liberi.add(x);
    return x;
  };
  const nodo = (n) => {
    if (TIPI.test(n.type)) return;
    if (SOLO_VALORE.has(n.type)) return nodo(n.expression);
    if (n.type === "Identifier") return void pezzi.push(id(n.name));
    if (n.type === "JSXIdentifier") return void pezzi.push(/^[A-Z]/.test(n.name) ? id(n.name) : "." + n.name);
    if (/^(?:String|Numeric|Boolean|BigInt|RegExp)Literal$|^TemplateElement$|^JSXText$/.test(n.type)) {
      if (n.type === "JSXText" && !n.value.trim()) return;
      pezzi.push("?" + n.type);
      valori_.push(suUnaRiga(testo.slice(n.start, n.end)));
      return;
    }
    if (/Statement$|^VariableDeclaration$|^FunctionDeclaration$/.test(n.type) && n.type !== "BlockStatement") quanteIstruzioni++;
    pezzi.push(n.type);
    for (const k in n) {
      if (SALTA.has(k)) continue;
      const v = n[k];
      if ((k === "property" || k === "key" || k === "label") && v && !n.computed && v.type) pezzi.push("." + chiaveDi(v));
      else if (Array.isArray(v)) {
        pezzi.push("[");
        for (const x of v) if (x && x.type) nodo(x); else pezzi.push("-");
        pezzi.push("]");
      } else if (v && v.type) nodo(v);
      else if (typeof v === "string" || v === true) pezzi.push(`${k}=${v}`);
    }
  };
  pezzi.push(f.async ? "async" : "", f.generator ? "gen" : "", f.kind === "get" || f.kind === "set" ? f.kind : "");
  f.params.forEach((p) => nodo(p));
  nodo(f.body);
  return { pezzi, valori: valori_, liberi: [...liberi], istruzioni: quanteIstruzioni };
}

const impasto = (s) => createHash("sha256").update(s).digest("hex");

// Che cosa vuol dire ogni nome preso da fuori: un import, una funzione (con dentro le stesse cose), un valore fisso. Una
// variabile del file che puo' cambiare (`const aperti = new Map()`) e' di quel file e basta: due copie che usano ognuna
// la sua non si possono unire.
class Origini {
  constructor(rel, albero) {
    this.rel = rel;
    this.importi = new Map();
    this.definiti = new Map();
    this.gia = new Map();
    for (let s of albero.program.body) {
      if (s.type === "ImportDeclaration") {
        for (const x of s.specifiers) this.importi.set(x.local.name, `import ${s.source.value} ${x.imported ? chiaveDi(x.imported) : x.type}`);
        continue;
      }
      if (/^Export(?:Named|Default)Declaration$/.test(s.type) && s.declaration) s = s.declaration;
      for (const d of s.type === "VariableDeclaration" ? s.declarations : []) {
        const da = d.init && requireDi(d.init);
        if (da) for (const x of nomiLegati(d.id)) this.importi.set(x, `import ${da} ${eNome(d.id) ? "*" : x}`);
        else for (const x of nomiLegati(d.id)) this.definiti.set(x, eNome(d.id) && s.kind === "const" ? d.init : null);
      }
      if (s.type === "FunctionDeclaration" && s.id) this.definiti.set(s.id.name, s);
      else if (s.type === "ClassDeclaration" && s.id) this.definiti.set(s.id.name, null);
    }
  }

  di(nome) {
    if (!this.gia.has(nome)) {
      this.gia.set(nome, "in giro"); // una funzione che richiama se stessa passando per un'altra
      this.gia.set(nome, this.cerca(nome));
    }
    return this.gia.get(nome);
  }

  cerca(nome) {
    if (this.importi.has(nome)) return this.importi.get(nome);
    if (!this.definiti.has(nome)) return ""; // del linguaggio o del browser
    const n = this.definiti.get(nome);
    if (n && eFunzione(n)) {
      const i = impronta(n, nome);
      return "def " + impasto([...i.pezzi, ...i.valori, ...i.liberi.map((x) => this.di(x))].join("\u0000")).slice(0, 16);
    }
    const tutta = /^[A-Z][A-Z0-9_]*$/.test(nome);
    return n && fermo(n, tutta) ? "= " + impasto(testo.slice(n.start, n.end)).slice(0, 16) : `? ${this.rel} ${nome}`;
  }
}

// un valore che non cambia: testi, numeri, espressioni regolari; liste e oggetti solo se il nome e' tutto maiuscolo
function fermo(n, tutta) {
  if (valoreFisso(n)) return true;
  if (n.type === "RegExpLiteral") return !/[gy]/.test(n.flags); // con g e y ricorda dove era arrivata
  if (!tutta) return false;
  if (n.type === "ArrayExpression") return n.elements.length > 0 && n.elements.every((x) => x && fermo(x, true));
  return n.type === "ObjectExpression" && n.properties.length > 0 && n.properties.every((x) => x.type === "ObjectProperty" && !x.computed && fermo(x.value, true));
}

const requireDi = (n) => (n.type === "CallExpression" && eNome(n.callee, "require") && n.arguments[0] && n.arguments[0].type === "StringLiteral"
  ? n.arguments[0].value : null);

function funzioni(rel, albero) {
  const out = [], origini = new Origini(rel, albero);
  const visita = (n, nome, classe, sopra) => {
    if (eFunzione(n) && n.body) {
      const suo = n.id ? n.id.name : n.key ? chiaveDi(n.key) : nome;
      if (suo && n.loc.end.line - n.loc.start.line >= 4) {
        const i = impronta(n, suo);
        if (i.istruzioni >= MIN_ISTRUZIONI && i.pezzi.length >= MIN_PEZZI && !i.liberi.some((x) => sopra.has(x))) {
          out.push({ n: suo, a: n.loc.start.line, b: n.loc.end.line, k: impasto(i.pezzi.join("\u0000")), v: i.valori, c: classe,
            p: n.params.map((p) => (eNome(p) ? p.name : suUnaRiga(testo.slice(p.start, p.end)).slice(0, 40))), l: i.liberi.map((x) => origini.di(x)) });
        }
      }
      sopra = new Set([...sopra, ...legati(n)]);
      classe = "";
    }
    for (const f of figli(n)) {
      const di = n.type === "VariableDeclarator" ? chiaveDi(n.id) : n.type === "ObjectProperty" || n.type === "ClassProperty" ? chiaveDi(n.key)
        : n.type === "AssignmentExpression" && n.left.type === "MemberExpression" && !n.left.computed ? chiaveDi(n.left.property) : "";
      visita(f, di, n.type === "ClassBody" ? classe : /^Class/.test(n.type) && n.body === f ? (n.id ? n.id.name : "(classe)") : n.type === "ObjectExpression" && f.type === "ObjectMethod" ? "(oggetto)" : classe, sopra);
    }
  };
  visita(albero.program, "", "", new Set());
  return out;
}

function importati(albero) {
  const out = new Set();
  for (const n of tutti(albero.program)) {
    const s = (n.type === "ImportDeclaration" || n.type === "ExportNamedDeclaration" || n.type === "ExportAllDeclaration") && n.source ? n.source.value
      : n.type === "CallExpression" ? requireDi(n) || (n.callee.type === "Import" && n.arguments[0].type === "StringLiteral" ? n.arguments[0].value : null) : null;
    if (s && s.startsWith(".")) out.add(s);
  }
  return [...out];
}

// ---------------------------------------------------------------- lettura
function opzioni(percorso, tipo) {
  const p = percorso.toLowerCase();
  const plugins = /\.(ts|mts|cts)$/.test(p) ? ["typescript", "decorators-legacy"] : p.endsWith(".tsx") ? ["typescript", "jsx", "decorators-legacy"]
    : ["jsx", "decorators-legacy"];
  return { sourceType: tipo, plugins, errorRecovery: true, attachComment: false, allowImportExportEverywhere: true, allowSuperOutsideMethod: true,
    allowUndeclaredExports: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true };
}

const fd = openSync(uscita, "w");  // tcv: ignore[tcv-js-external-to-path] percorsi scritti da TCV
for (const [rel, assoluto] of FILE) {
  let out;
  try {
    testo = readFileSync(assoluto, "utf8").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    righe = testo.split("\n");
    unitaFile = null;
    let albero;
    try {
      albero = parse(testo, opzioni(rel, "module"));
    } catch {
      albero = parse(testo, opzioni(rel, "script"));
    }
    commenti = albero.comments || [];
    frecciaNuda = (testo.match(/[(,=]\s*[A-Za-z_$][\w$]*\s*=>/g) || []).length > (testo.match(/\(\s*[A-Za-z_$][\w$]*\s*\)\s*=>/g) || []).length;
    const esm = albero.program.body.some((s) => /^(?:Import|Export)/.test(s.type));
    out = { p: rel, c: cambi(rel, albero), f: funzioni(rel, albero), i: importati(albero),
      t: esm ? "esm" : /\brequire\(|\bmodule\.exports\b/.test(testo) ? "cjs" : "script" };
  } catch (e) {
    out = { p: rel, e: String((e && e.message) || e).slice(0, 200) };
  }
  writeSync(fd, JSON.stringify(out) + "\n");
}
closeSync(fd);
