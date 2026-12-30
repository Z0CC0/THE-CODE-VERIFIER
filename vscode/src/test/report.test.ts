import { strict as assert } from "node:assert";
import { test } from "node:test";

import {
  almeno,
  conta,
  convertiReport as convertiReportIn,
  normalizzaPercorso,
  rigaDaZero,
  type Conversione,
  type Gravita,
} from "../report";
import { italiano } from "./italiano";

/** I messaggi si controllano in italiano: cosi' passano anche da l10n/bundle.l10n.it.json. */
function convertiReport(report: unknown, gravitaMinima?: Gravita): Conversione {
  return convertiReportIn(report, italiano, gravitaMinima);
}

/** Stessa forma di un report.json vero di `tcv scan --only flow,bandit` (campi non usati tolti). */
function reportVero(): Record<string, unknown> {
  return {
    schema: 1,
    root: "C:\\progetto",
    warnings: [],
    tools: [
      { name: "bandit", state: "ok", detail: "", findings: 5 },
      { name: "flow", state: "ok", detail: "2 funzioni in 2 file", findings: 2 },
    ],
    findings: [
      {
        tool: "bandit", rule_id: "B602",
        message: "subprocess_popen_with_shell_equals_true: subprocess call with shell=True identified, security issue.",
        severity: "high", category: "security", path: "pkg/app.py", line: 7, cwe: ["CWE-78"],
        status: "active", notes: [], fingerprint: "9f87cd759683d16b90f3", review: null, in_test: false,
        trace: [["pkg/app.py", 5, "entra: testo scritto dall'utente"], ["pkg/app.py", 7, "usati qui"]],
      },
      {
        tool: "flow", rule_id: "external-to-code",
        message: "Dati esterni (testo scritto dall'utente) vengono eseguiti come codice Python",
        severity: "medium", category: "security", path: "pkg/app.py", line: 6, cwe: ["CWE-94"],
        status: "active", notes: [], fingerprint: "bb08bf1499e0f82db034", review: null, in_test: false,
        trace: [["pkg/app.py", 6, "entra: testo scritto dall'utente"], ["pkg/app.py", 6, "usati qui"]],
      },
      {
        tool: "bandit", rule_id: "B307",
        message: "blacklist: Use of possibly insecure function - consider using safer ast.literal_eval.",
        severity: "medium", category: "security", path: "pkg/app.py", line: 6, cwe: ["CWE-78"],
        status: "active", notes: [], fingerprint: "8c3ed1d9f666d3e48148", review: null, in_test: false, trace: [],
      },
      {
        tool: "bandit", rule_id: "B404",
        message: "blacklist: Consider possible security implications associated with the subprocess module.",
        severity: "info", category: "security", path: "pkg/app.py", line: 1, cwe: ["CWE-78"],
        status: "active", notes: ["Gravita' ridotta"], fingerprint: "a50818bb5f776f76db2d", review: null,
        in_test: false, trace: [],
      },
    ],
  };
}

test("report vero: gravita', codici, righe da 0, ordine e trace", () => {
  const c = convertiReport(reportVero(), "low");
  assert.deepEqual([...c.perFile.keys()], ["pkg/app.py"]);
  const d = c.perFile.get("pkg/app.py");
  assert.ok(d);
  // B404 e' "info": sotto la soglia "low" resta fuori.
  assert.equal(c.scartati, 1);
  assert.equal(conta(c), 3);
  assert.deepEqual(
    d.map((x) => [x.line, x.code, x.livello]),
    [
      [5, "flow/external-to-code", "warning"],
      [5, "bandit/B307", "warning"],
      [6, "bandit/B602", "error"],
    ],
  );
  const b602 = d[2]!;
  assert.equal(b602.source, "TCV");
  assert.equal(b602.gravita, "high");
  assert.equal(b602.fingerprint, "9f87cd759683d16b90f3");
  assert.deepEqual(b602.related, [
    { path: "pkg/app.py", line: 4, message: "entra: testo scritto dall'utente" },
    { path: "pkg/app.py", line: 6, message: "usati qui" },
  ]);
  assert.deepEqual(d[1]!.related, []);
  assert.equal(c.root, "C:\\progetto");
  assert.deepEqual(c.strumentiFalliti, []);
  assert.deepEqual(c.senzaFile, []);
});

test("gravita' minima info: entra anche l'avviso info, come suggerimento", () => {
  const c = convertiReport(reportVero(), "info");
  assert.equal(conta(c), 4);
  assert.equal(c.scartati, 0);
  const primo = c.perFile.get("pkg/app.py")![0]!;
  assert.equal(primo.code, "bandit/B404");
  assert.equal(primo.line, 0);
  assert.equal(primo.livello, "hint");
});

test("gravita' minima high: restano solo critical e high", () => {
  const c = convertiReport(reportVero(), "high");
  assert.equal(conta(c), 1);
  assert.equal(c.scartati, 3);
});

test("critical e' un errore, low un'informazione; gravita' sconosciuta trattata come info", () => {
  const r = {
    findings: [
      { tool: "secrets", rule_id: "k", message: "chiave", severity: "critical", path: "a.py", line: 2, status: "active" },
      { tool: "ruff", rule_id: "F1", message: "x", severity: "low", path: "a.py", line: 3, status: "active" },
      { tool: "t", rule_id: "r", message: "strana", severity: "boh", path: "a.py", line: 4, status: "active" },
    ],
  };
  const d = convertiReport(r, "info").perFile.get("a.py")!;
  assert.deepEqual(d.map((x) => x.livello), ["error", "information", "hint"]);
  assert.equal(d[2]!.gravita, "info");
  assert.equal(convertiReport(r, "low").scartati, 1);
});

test("solo gli avvisi active; path null va fra quelli senza file; line null diventa 0", () => {
  const r = {
    findings: [
      { tool: "bandit", rule_id: "B1", message: "soppresso", severity: "high", path: "a.py", line: 3, status: "suppressed" },
      { tool: "supplychain", rule_id: "S1", message: "progetto", severity: "medium", path: null, line: null, status: "active" },
      { tool: "secrets", rule_id: "K1", message: "senza riga", severity: "high", path: "conf/x.env", line: null, status: "active" },
    ],
  };
  const c = convertiReport(r);
  assert.equal(c.scartati, 1);
  assert.deepEqual(c.senzaFile, [{ code: "supplychain/S1", gravita: "medium", message: "progetto" }]);
  assert.equal(c.perFile.get("conf/x.env")![0]!.line, 0);
  assert.equal(c.perFile.has("a.py"), false);
});

test("il verdetto della revisione si aggiunge al messaggio", () => {
  const r = {
    findings: [
      {
        tool: "flow", rule_id: "x", message: "Dati esterni eseguiti", severity: "high", path: "a.py", line: 1,
        status: "active", review: { verdict: "confirmed", reason: "input dell'utente", severity: null },
      },
      {
        tool: "flow", rule_id: "y", message: "Forse", severity: "high", path: "a.py", line: 2,
        status: "active", review: { verdict: "uncertain", reason: "" },
      },
    ],
  };
  const d = convertiReport(r).perFile.get("a.py")!;
  assert.equal(d[0]!.message, "Dati esterni eseguiti — revisione: confermato (input dell'utente)");
  assert.equal(d[1]!.message, "Forse — revisione: incerto");
});

test("strumenti falliti e avvertimenti escono dal report", () => {
  const r = {
    findings: [],
    tools: [
      { name: "mypy", state: "failed", detail: "uscito con 2" },
      { name: "ruff", state: "ok", detail: "" },
      { name: "pysa", state: "skipped", detail: "" },
    ],
    warnings: ["cache non scrivibile"],
  };
  const c = convertiReport(r);
  assert.deepEqual(c.strumentiFalliti, [{ name: "mypy", detail: "uscito con 2" }]);
  assert.deepEqual(c.avvertimenti, ["cache non scrivibile"]);
  assert.equal(conta(c), 0);
});

test("passi della trace senza percorso usano il file dell'avviso", () => {
  const r = {
    findings: [
      {
        tool: "flow", rule_id: "z", message: "m", severity: "medium", path: "pkg\\b.py", line: 9, status: "active",
        trace: [[null, 3, "entra"], ["./pkg/c.py", null, ""], "rotto"],
      },
    ],
  };
  const d = convertiReport(r).perFile.get("pkg/b.py")![0]!;
  assert.deepEqual(d.related, [
    { path: "pkg/b.py", line: 2, message: "entra" },
    { path: "pkg/c.py", line: 0, message: "passo" },
  ]);
});

test("un file che non e' un report fa errore", () => {
  assert.throws(() => convertiReport(null), /findings/);
  assert.throws(() => convertiReport({ root: "x" }), /findings/);
  assert.throws(() => convertiReport([]), /findings/);
});

test("aiuti: percorsi, righe, soglia", () => {
  assert.equal(normalizzaPercorso("pkg\\a.py"), "pkg/a.py");
  assert.equal(normalizzaPercorso("./a.py"), "a.py");
  assert.equal(normalizzaPercorso(""), null);
  assert.equal(normalizzaPercorso(null), null);
  assert.equal(rigaDaZero(1), 0);
  assert.equal(rigaDaZero(12), 11);
  assert.equal(rigaDaZero(0), 0);
  assert.equal(rigaDaZero(null), 0);
  assert.equal(rigaDaZero(2.5), 0);
  assert.equal(almeno("critical", "low"), true);
  assert.equal(almeno("info", "low"), false);
  assert.equal(almeno("low", "low"), true);
});
