// THE CODE VERIFIER, strumento flow-js: legge file JavaScript e TypeScript con @babel/parser e scrive per
// ognuno un albero semplificato (una riga JSON per file). Il codice letto non viene mai eseguito.
//
// Uso: node flow-js.mjs <cartella con node_modules/@babel/parser> <elenco.json> <uscita.jsonl> [intero]
// elenco.json: [[percorso relativo, percorso assoluto], ...]
//
// Funzioni: [nome, flag (1 async, 2 freccia, 4 generatore, 8 gestore IPC, 16 azione del server), genitore, classe, tipo,
// statico, parametri, corpo, riga, dichiarato]. «dichiarato» e' null, oppure {p: per ogni parametro [decoratori, nome del
// tipo], m: i decoratori del metodo}; un decoratore e' [nome, primo argomento se e' un testo, nomi degli altri argomenti].
// Classi: [nome, base, membri, funzione che la contiene, riga].
// Ogni nodo e' una lista [tipo, riga, ...]. Funzioni e classi stanno in due tabelle a parte ("f" e "c") e
// nell'albero compaiono come ["fn", riga, id] e ["class", riga, id]: chi analizza non deve cercarle.
//
// Con «intero» (lo usano le prove, src/tcv/prove) scrive invece l'albero di @babel/parser com'e', senza i tipi: ogni
// nodo e' [tipo, riga, colonna, riga finale, colonna finale, {campi}], colonne da 0.

import { createRequire } from "node:module";
import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";

const [, , cartella, elenco, uscita, modo] = process.argv;
const { parse } = createRequire(join(cartella, "package.json"))("@babel/parser");

const MAX_TESTO = 2000;
let funzioni, classi, pilaFunzioni, pilaClassi;

function riga(n) {
  return n && n.loc ? n.loc.start.line : 0;
}

function chiave(n, calcolata) {
  if (!calcolata && n.type === "Identifier") return [n.name, null];
  if (n.type === "PrivateName") return ["#" + n.id.name, null];
  if (n.type === "StringLiteral") return [n.value, null];
  if (n.type === "NumericLiteral") return [String(n.value), null];
  return [null, x(n)];
}

// Tipi TypeScript che non possono portare testo: numero, booleano, letterali e loro unioni o liste.
function tipoSicuro(t) {
  if (!t) return false;
  switch (t.type) {
    case "TSNumberKeyword": case "TSBooleanKeyword": case "TSBigIntKeyword": case "TSLiteralType":
    case "TSNullKeyword": case "TSUndefinedKeyword": case "TSVoidKeyword":
      return true;
    case "TSUnionType":
      return t.types.every(tipoSicuro);
    case "TSArrayType":
      return tipoSicuro(t.elementType);
    case "TSParenthesizedType":
      return tipoSicuro(t.typeAnnotation);
    default:
      return false;
  }
}

// Il nome del tipo dichiarato, se e' uno solo: Servizio, Servizio | null, modulo.Servizio.
function nomeTipo(nodo) {
  let t = nodo && nodo.typeAnnotation && nodo.typeAnnotation.typeAnnotation;
  if (t && t.type === "TSUnionType") t = t.types.find((q) => q.type === "TSTypeReference");
  if (!t || t.type !== "TSTypeReference") return null;
  return t.typeName.type === "Identifier" ? t.typeName.name : t.typeName.right ? t.typeName.right.name : null;
}

// Il parametro senza `private readonly` davanti e senza il valore predefinito.
function nudo(p) {
  while (p && (p.type === "TSParameterProperty" || p.type === "AssignmentPattern")) p = p.type === "TSParameterProperty" ? p.parameter : p.left;
  return p;
}

function nomeDi(e) {
  if (!e) return null;
  if (e.type === "NewExpression" || e.type === "CallExpression") return nomeDi(e.callee);
  if (e.type === "MemberExpression") return nomeDi(e.property);
  return e.type === "Identifier" ? e.name : null;
}

function decoratori(n) {
  return (n.decorators || []).map((d) => {
    const chiamata = d.expression.type === "CallExpression";
    const argomenti = chiamata ? d.expression.arguments : [];
    const testo = argomenti.length && argomenti[0].type === "StringLiteral" ? argomenti[0].value : null;
    return [nomeDi(d.expression), testo, argomenti.map(nomeDi).filter(Boolean)];
  });
}

// Cio' che i decoratori e i tipi dicono di una funzione: da dove arrivano i parametri, di che classe sono.
function dichiarato(n, params) {
  const p = params.map((q) => [decoratori(q), nomeTipo(nudo(q))]);
  const m = decoratori(n);
  return m.length || p.some((q) => q[0].length || q[1]) ? { p, m } : null;
}

function azioneDelServer(n) {
  return Boolean(n.body && n.body.directives && n.body.directives.some((d) => d.value.value === "use server"));
}

// Primo parametro dichiarato come evento IPC di Electron: la funzione e' un gestore di ipcMain, chiunque la registri.
function gestoreIpc(params) {
  const p = params.find((q) => !(q.type === "Identifier" && q.name === "this"));
  const t = p && p.typeAnnotation && p.typeAnnotation.typeAnnotation;
  if (!t || t.type !== "TSTypeReference") return false;
  const nome = t.typeName.type === "Identifier" ? t.typeName.name : t.typeName.right && t.typeName.right.name;
  return nome === "IpcMainInvokeEvent" || nome === "IpcMainEvent";
}

function funzione(n, nome, tipo = "", statico = 0) {
  const id = funzioni.length;
  funzioni.push(null);
  const genitore = pilaFunzioni.length ? pilaFunzioni[pilaFunzioni.length - 1] : -1;
  const classe = pilaClassi.length ? pilaClassi[pilaClassi.length - 1] : -1;
  pilaFunzioni.push(id);
  pilaClassi.push(-1); // dentro una funzione si e' fuori dalla classe (tranne le frecce, che ereditano `this`)
  const scritti = n.params.filter((p) => !(p.type === "Identifier" && p.name === "this"));
  const parametri = scritti.map((p) => {
    const out = pat(p);
    const dentro = nudo(p);
    if (dentro && dentro.type === "Identifier" && dentro.typeAnnotation && tipoSicuro(dentro.typeAnnotation.typeAnnotation)) {
      let q = out;
      while (q[0] !== "id") q = q[2];
      q.push(1);
    }
    return out;
  });
  let corpo;
  if (!n.body) corpo = [];
  else if (n.body.type === "BlockStatement") corpo = blocco(n.body);
  else corpo = [["ret", riga(n.body), x(n.body)]];
  pilaClassi.pop();
  pilaFunzioni.pop();
  const flag = (n.async ? 1 : 0) | (n.type === "ArrowFunctionExpression" ? 2 : 0) | (n.generator ? 4 : 0) |
    (gestoreIpc(n.params) ? 8 : 0) | (azioneDelServer(n) ? 16 : 0);
  funzioni[id] = [nome || (n.id && n.id.name) || null, flag, genitore, classe, tipo, statico, parametri, corpo,
    riga(n), dichiarato(n, scritti)];
  return id;
}

function classe(n, nome) {
  const id = classi.length;
  classi.push(null);
  const genitore = pilaFunzioni.length ? pilaFunzioni[pilaFunzioni.length - 1] : -1;
  const base = n.superClass ? x(n.superClass) : null;
  const membri = [];
  pilaClassi.push(id);
  const salvaFunzioni = pilaFunzioni;
  pilaFunzioni = []; // i metodi non vedono le variabili della funzione che definisce la classe come proprie
  for (const m of n.body.body) {
    const statico = m.static ? 1 : 0;
    if (m.type === "ClassMethod" || m.type === "ClassPrivateMethod") {
      if (!m.body) continue;
      const [k, kx] = chiave(m.key, m.computed);
      membri.push(["m", k, kx, m.kind, statico, funzione(m, k, m.kind, statico)]);
    } else if (m.type === "ClassProperty" || m.type === "ClassPrivateProperty" || m.type === "ClassAccessorProperty") {
      if (m.declare) continue;
      const [k, kx] = chiave(m.key, m.computed);
      membri.push(["f", k, kx, statico, m.value ? x(m.value, k) : null, nomeTipo(m)]);
    } else if (m.type === "StaticBlock") {
      membri.push(["sb", m.body.map(s).filter(Boolean)]);
    }
  }
  pilaFunzioni = salvaFunzioni;
  pilaClassi.pop();
  classi[id] = [nome || (n.id && n.id.name) || null, base, membri, genitore, riga(n)];
  return id;
}

function nomeJsx(n) {
  if (!n) return "";
  if (n.type === "JSXIdentifier") return n.name;
  if (n.type === "JSXMemberExpression") return nomeJsx(n.object) + "." + n.property.name;
  if (n.type === "JSXNamespacedName") return n.namespace.name + ":" + n.name.name;
  return "";
}

function valoreJsx(v) {
  if (!v) return null;
  if (v.type === "JSXExpressionContainer") return v.expression.type === "JSXEmptyExpression" ? null : x(v.expression);
  return x(v);
}

function x(n, nome) {
  if (!n) return null;
  const L = riga(n);
  switch (n.type) {
    case "Identifier": return ["id", L, n.name];
    case "PrivateName": return ["id", L, "#" + n.id.name];
    case "ThisExpression": return ["this", L];
    case "Super": return ["super", L];
    case "StringLiteral": return ["str", L, n.value.slice(0, MAX_TESTO)];
    case "BooleanLiteral": return ["lit", L, n.value];
    case "NullLiteral": return ["lit", L, null];
    case "NumericLiteral": case "BigIntLiteral": case "DecimalLiteral":
      return ["lit", L];
    case "RegExpLiteral": return ["re", L, n.pattern, n.flags];
    case "TemplateLiteral":
      return ["tpl", L, n.quasis.map((q) => (q.value.cooked ?? q.value.raw).slice(0, MAX_TESTO)), n.expressions.map((e) => x(e))];
    case "TaggedTemplateExpression": return ["tag", L, x(n.tag), x(n.quasi)];
    case "MemberExpression": case "OptionalMemberExpression": {
      const [k, kx] = chiave(n.property, n.computed);
      return ["mem", L, x(n.object), k, kx];
    }
    case "CallExpression": case "OptionalCallExpression":
      if (n.callee.type === "Import") return ["import", L, x(n.arguments[0])];
      return ["call", L, x(n.callee), n.arguments.map((a) => x(a)), 0];
    case "NewExpression": return ["call", L, x(n.callee), n.arguments.map((a) => x(a)), 1];
    case "ImportExpression": return ["import", L, x(n.source)];
    case "SpreadElement": return ["spread", L, x(n.argument)];
    case "FunctionExpression": case "ArrowFunctionExpression": {
      // una freccia scritta come campo della classe resta dentro la classe: `this` e' l'oggetto
      if (n.type !== "ArrowFunctionExpression") return ["fn", L, funzione(n, nome)];
      const c = pilaClassi.length ? pilaClassi[pilaClassi.length - 1] : -1;
      if (c >= 0) {
        pilaClassi.push(c);
        const id = funzione(n, nome, "field");
        pilaClassi.pop();
        return ["fn", L, id];
      }
      return ["fn", L, funzione(n, nome)];
    }
    case "ClassExpression": return ["class", L, classe(n, nome)];
    case "BinaryExpression": return ["bin", L, n.operator, x(n.left), x(n.right)];
    case "LogicalExpression": return ["log", L, n.operator, x(n.left), x(n.right)];
    case "UnaryExpression": return ["un", L, n.operator, x(n.argument)];
    case "UpdateExpression": return ["upd", L, x(n.argument)];
    case "ConditionalExpression": return ["cond", L, x(n.test), x(n.consequent), x(n.alternate)];
    case "AssignmentExpression": {
      const destra = n.left.type === "Identifier" ? x(n.right, n.left.name)
        : n.left.type === "MemberExpression" && !n.left.computed ? x(n.right, n.left.property.name) : x(n.right);
      return ["assign", L, n.operator, pat(n.left), destra];
    }
    case "SequenceExpression": return ["seq", L, n.expressions.map((e) => x(e))];
    case "ArrayExpression": return ["arr", L, n.elements.map((e) => (e ? x(e) : null))];
    case "ObjectExpression":
      return ["obj", L, n.properties.map((p) => {
        if (p.type === "SpreadElement") return ["spread", riga(p), x(p.argument)];
        const [k, kx] = chiave(p.key, p.computed);
        if (p.type === "ObjectMethod") return ["p", k, kx, ["fn", riga(p), funzione(p, k, p.kind === "method" ? "method" : p.kind)]];
        return ["p", k, kx, x(p.value, k)];
      })];
    case "AwaitExpression": return ["await", L, x(n.argument)];
    case "YieldExpression": return ["yield", L, n.argument ? x(n.argument) : null];
    case "TSAsExpression": case "TSTypeAssertion":
      // «as number»: chi scrive lo promette, ma nessuno lo controlla quando il programma gira
      return tipoSicuro(n.typeAnnotation) ? ["cast", L, x(n.expression, nome)] : x(n.expression, nome);
    case "ParenthesizedExpression": case "TSSatisfiesExpression": case "TSNonNullExpression":
    case "TypeCastExpression": case "TSInstantiationExpression":
      return x(n.expression, nome);
    case "JSXElement":
      return ["jsx", L, nomeJsx(n.openingElement.name),
        n.openingElement.attributes.map((a) => (a.type === "JSXSpreadAttribute" ? ["spread", riga(a), x(a.argument)]
          : ["a", nomeJsx(a.name), valoreJsx(a.value)])),
        n.children.map(figlio).filter(Boolean)];
    case "JSXFragment": return ["jsx", L, "", [], n.children.map(figlio).filter(Boolean)];
    case "MetaProperty": return ["meta", L, n.meta.name + "." + n.property.name];
    default: return ["other", L];
  }
}

function figlio(c) {
  if (c.type === "JSXText") return null;
  if (c.type === "JSXExpressionContainer") return c.expression.type === "JSXEmptyExpression" ? null : x(c.expression);
  if (c.type === "JSXSpreadChild") return x(c.expression);
  return x(c);
}

function pat(n) {
  if (!n) return null;
  const L = riga(n);
  switch (n.type) {
    case "Identifier": return ["id", L, n.name];
    case "ObjectPattern":
      return ["opat", L, n.properties.map((p) => {
        if (p.type === "RestElement") return ["rest", riga(p), pat(p.argument)];
        const [k, kx] = chiave(p.key, p.computed);
        return ["pp", k, kx, pat(p.value)];
      })];
    case "ArrayPattern": return ["apat", L, n.elements.map((e) => (e ? pat(e) : null))];
    case "AssignmentPattern": return ["def", L, pat(n.left), x(n.right)];
    case "RestElement": return ["rest", L, pat(n.argument)];
    case "TSParameterProperty": return ["tsprop", L, pat(n.parameter)];
    case "MemberExpression": case "OptionalMemberExpression": return x(n);
    case "TSAsExpression": case "TSNonNullExpression": case "TSSatisfiesExpression": case "TSTypeAssertion":
    case "ParenthesizedExpression":
      return pat(n.expression);
    default: return ["other", L];
  }
}

function blocco(n) {
  if (!n) return [];
  if (n.type === "BlockStatement") return n.body.map(s).filter(Boolean);
  const una = s(n);
  return una ? [una] : [];
}

function nomiDichiarati(p, out) {
  if (!p) return out;
  if (p.type === "Identifier") out.push(p.name);
  else if (p.type === "ObjectPattern") p.properties.forEach((q) => nomiDichiarati(q.type === "RestElement" ? q.argument : q.value, out));
  else if (p.type === "ArrayPattern") p.elements.forEach((q) => nomiDichiarati(q, out));
  else if (p.type === "AssignmentPattern") nomiDichiarati(p.left, out);
  else if (p.type === "RestElement") nomiDichiarati(p.argument, out);
  return out;
}

function nomeEsportato(n) {
  return n.type === "StringLiteral" ? n.value : n.name;
}

function s(n) {
  if (!n) return null;
  const L = riga(n);
  switch (n.type) {
    case "VariableDeclaration":
      if (n.declare) return null;
      return ["var", L, n.declarations.map((d) => [pat(d.id), d.init ? x(d.init, d.id.type === "Identifier" ? d.id.name : null) : null]), n.kind];
    case "ExpressionStatement": return ["expr", L, x(n.expression)];
    case "ReturnStatement": return ["ret", L, n.argument ? x(n.argument) : null];
    case "ThrowStatement": return ["throw", L, x(n.argument)];
    case "IfStatement": return ["if", L, x(n.test), blocco(n.consequent), n.alternate ? blocco(n.alternate) : null];
    case "BlockStatement": return ["block", L, blocco(n)];
    case "ForStatement": {
      const inizio = !n.init ? [] : n.init.type === "VariableDeclaration" ? [s(n.init)] : [["expr", L, x(n.init)]];
      return ["for", L, inizio.filter(Boolean), n.test ? x(n.test) : null, n.update ? x(n.update) : null, blocco(n.body)];
    }
    case "ForInStatement": case "ForOfStatement": {
      const sinistra = n.left.type === "VariableDeclaration" ? pat(n.left.declarations[0].id) : pat(n.left);
      return ["forin", L, sinistra, x(n.right), blocco(n.body), n.type === "ForOfStatement" ? 1 : 0];
    }
    case "WhileStatement": case "DoWhileStatement": return ["while", L, x(n.test), blocco(n.body)];
    case "TryStatement":
      return ["try", L, blocco(n.block), n.handler && n.handler.param ? pat(n.handler.param) : null,
        n.handler ? blocco(n.handler.body) : null, n.finalizer ? blocco(n.finalizer) : null];
    case "SwitchStatement":
      return ["switch", L, x(n.discriminant), n.cases.map((c) => [c.test ? x(c.test) : null, c.consequent.map(s).filter(Boolean)])];
    case "BreakStatement": return ["break", L];
    case "ContinueStatement": return ["cont", L];
    case "LabeledStatement": return s(n.body);
    case "WithStatement": return ["block", L, blocco(n.body)];
    case "FunctionDeclaration":
      if (!n.body || n.declare) return null;
      return ["fndecl", L, funzione(n, n.id ? n.id.name : null), n.id ? n.id.name : null];
    case "ClassDeclaration":
      if (n.declare) return null;
      return ["classdecl", L, classe(n, n.id ? n.id.name : null), n.id ? n.id.name : null];
    case "ImportDeclaration": {
      const diTipo = (p) => p.importKind === "type" || p.importKind === "typeof";
      const coppia = (p) => [p.local.name,
        p.type === "ImportDefaultSpecifier" ? "default" : p.type === "ImportNamespaceSpecifier" ? "*" : nomeEsportato(p.imported)];
      if (diTipo(n)) return ["impt", L, n.source.value, n.specifiers.map(coppia)];
      return ["imp", L, n.source.value, n.specifiers.filter((p) => !diTipo(p)).map(coppia), n.specifiers.filter(diTipo).map(coppia)];
    }
    case "ExportNamedDeclaration": {
      if (n.exportKind === "type") return null;
      if (n.declaration) {
        const d = n.declaration;
        const dentro = s(d);
        if (!dentro) return null;
        const nomi = d.type === "VariableDeclaration" ? d.declarations.flatMap((v) => nomiDichiarati(v.id, []))
          : d.id ? [d.id.name] : [];
        return ["exp", L, dentro, nomi.map((k) => [k, k]), null];
      }
      const coppie = n.specifiers.filter((p) => p.exportKind !== "type").map((p) =>
        p.type === "ExportNamespaceSpecifier" ? ["*", nomeEsportato(p.exported)]
          : p.type === "ExportDefaultSpecifier" ? ["default", nomeEsportato(p.exported)]
            : [nomeEsportato(p.local), nomeEsportato(p.exported)]);
      return ["exp", L, null, coppie, n.source ? n.source.value : null];
    }
    case "ExportAllDeclaration":
      if (n.exportKind === "type") return null;
      return ["expall", L, n.source.value];
    case "ExportDefaultDeclaration": {
      const d = n.declaration;
      if (d.type === "FunctionDeclaration") {
        if (!d.body) return null;
        return ["expdef", L, ["fn", riga(d), funzione(d, d.id ? d.id.name : "default")], d.id ? d.id.name : null];
      }
      if (d.type === "ClassDeclaration") return ["expdef", L, ["class", riga(d), classe(d, d.id ? d.id.name : "default")], d.id ? d.id.name : null];
      if (d.type === "TSInterfaceDeclaration" || d.type === "TSDeclareFunction") return null;
      return ["expdef", L, x(d, "default"), null];
    }
    case "TSExportAssignment":
      return ["expr", L, ["assign", L, "=", ["mem", L, ["id", L, "module"], "exports", null], x(n.expression)]];
    case "TSImportEqualsDeclaration":
      if (n.importKind === "type" || n.moduleReference.type !== "TSExternalModuleReference") return null;
      return ["var", L, [[["id", L, n.id.name], ["call", L, ["id", L, "require"], [["str", L, n.moduleReference.expression.value]], 0]]]];
    case "TSModuleDeclaration":
      if (n.declare || !n.body || n.body.type !== "TSModuleBlock") return null;
      return ["block", L, n.body.body.map(s).filter(Boolean)];
    default:
      return null;
  }
}

const SALTATI = new Set(["type", "start", "end", "loc", "range", "extra", "leadingComments", "trailingComments",
  "innerComments", "comments", "tokens", "errors", "typeAnnotation", "returnType", "typeParameters", "typeArguments",
  "superTypeParameters", "implements", "decorators", "interpreter", "definite", "predicate", "accessibility"]);

function intero(n) {
  if (Array.isArray(n)) return n.map(intero);
  if (n === null || typeof n !== "object") return typeof n === "bigint" ? String(n) : n;
  if (typeof n.type !== "string") return n.cooked !== undefined ? n.cooked : null; // il testo di un TemplateElement
  const campi = {};
  for (const [k, v] of Object.entries(n)) {
    if (SALTATI.has(k) || v === undefined || v === null || v === false) continue;
    campi[k] = intero(v);
  }
  const { start, end } = n.loc;
  return [n.type, start.line, start.column, end.line, end.column, campi];
}

function opzioni(percorso, tipo) {
  const p = percorso.toLowerCase();
  const ts = /\.(ts|mts|cts)$/.test(p);
  const plugins = ts ? ["typescript", "decorators-legacy"] : p.endsWith(".tsx") ? ["typescript", "jsx", "decorators-legacy"]
    : ["jsx", "decorators-legacy"];
  const out = { sourceType: tipo, plugins, errorRecovery: true, attachComment: false, allowImportExportEverywhere: true,
    allowSuperOutsideMethod: true, allowUndeclaredExports: true };
  if (tipo !== "commonjs") {
    out.allowReturnOutsideFunction = true;
    out.allowAwaitOutsideFunction = true;
  }
  return out;
}

const fd = openSync(uscita, "w");
for (const [rel, assoluto] of JSON.parse(readFileSync(elenco, "utf8"))) {
  funzioni = []; classi = []; pilaFunzioni = []; pilaClassi = [];
  let out;
  try {
    const testo = readFileSync(assoluto, "utf8");
    const primo = /\.(cjs|cts)$/i.test(rel) ? "commonjs" : "module";
    let albero;
    try {
      albero = parse(testo, opzioni(rel, primo));
    } catch (e) {
      albero = parse(testo, opzioni(rel, "script"));
    }
    out = modo === "intero" ? { p: rel, a: intero(albero.program.body) }
      : { p: rel, b: albero.program.body.map(s).filter(Boolean), f: funzioni, c: classi,
        d: (albero.program.directives || []).map((d) => d.value.value) };
  } catch (e) {
    out = { p: rel, e: String((e && e.message) || e).slice(0, 200) };
  }
  writeSync(fd, JSON.stringify(out) + "\n");
}
closeSync(fd);
