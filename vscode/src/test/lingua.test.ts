import { strict as assert } from "node:assert";
import { test } from "node:test";

import { inglese } from "../lingua";
import { convertiReport } from "../report";
import { trovaTcv, type Ambiente, type Disco } from "../trova";
import { italiano } from "./italiano";

test("i valori vanno al posto dei segnaposto, anche ripetuti; uno senza valore resta com'e'", () => {
  assert.equal(inglese("{0} and {1}, {0}", "a", 2), "a and 2, a");
  assert.equal(inglese("{0} {1}", "a"), "a {1}");
  assert.equal(inglese("{0}", "$& {1}"), "$& {1}"); // un valore non si rilegge come segnaposto
});

test("lo stesso messaggio in inglese e in italiano", () => {
  const amb: Ambiente = { piattaforma: "linux", env: { PATH: "/usr/bin" }, casa: "/home/io" };
  const vuoto: Disco = { file: () => false, cartella: () => false, leggi: () => undefined };
  const en = trovaTcv("tcvx", [], amb, vuoto, inglese);
  const it = trovaTcv("tcvx", [], amb, vuoto, italiano);
  assert.ok(!en.ok && !it.ok);
  assert.equal(en.errore, 'The program "tcvx" (tcv.comando) was not found in the folders of the PATH. Put its full path.');
  assert.equal(it.errore, 'Non trovo il programma "tcvx" (tcv.comando) nelle cartelle del PATH. Metti il percorso completo.');

  const report = {
    findings: [
      {
        tool: "flow", rule_id: "x", message: "m", severity: "high", path: "a.py", line: 1, status: "active",
        review: { verdict: "false_positive", reason: "r" }, trace: [["a.py", 1, ""]],
      },
    ],
  };
  const d = convertiReport(report, inglese).perFile.get("a.py")![0]!;
  assert.equal(d.message, "m — review: false positive (r)");
  assert.equal(d.related[0]!.message, "step");
});
