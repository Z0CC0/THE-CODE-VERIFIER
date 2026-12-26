import { strict as assert } from "node:assert";
import * as path from "node:path";
import { test } from "node:test";

import {
  argomentiScansione,
  mostraComando,
  normalizzaStrumenti,
  percorsoImpossibile,
  percorsoRelativo,
  serveElenco,
  STRUMENTI_VELOCI,
  strumentiPer,
} from "../comando";

test("un file: argomenti nell'ordine chiesto, senza --only ne' --untrusted", () => {
  assert.deepEqual(
    argomentiScansione({
      argomenti: [],
      radice: "C:\\progetto",
      modo: { tipo: "file", relativo: "pkg/app.py" },
      out: "C:\\tmp\\r",
      strumenti: "",
      nonFidato: false,
    }),
    ["scan", "C:\\progetto", "--files", "pkg/app.py", "--format", "json", "--out", "C:\\tmp\\r", "--no-history", "--quiet"],
  );
});

test("file cambiati con python -m tcv, strumenti e progetto non fidato", () => {
  assert.deepEqual(
    argomentiScansione({
      argomenti: ["-m", "tcv"],
      radice: "/p",
      modo: { tipo: "cambiati" },
      out: "/t/r",
      strumenti: " secrets, flow ,,bandit ",
      nonFidato: true,
    }),
    ["-m", "tcv", "scan", "/p", "--changed", "--format", "json", "--out", "/t/r", "--no-history", "--quiet",
      "--only", "secrets,flow,bandit", "--untrusted"],
  );
});

test("nome strano: il percorso passa da un file elenco (@file)", () => {
  const args = argomentiScansione({
    argomenti: [],
    radice: "/p",
    modo: { tipo: "file", relativo: "a,b.py", elenco: "/t/files.txt" },
    out: "/t/r",
    strumenti: "",
    nonFidato: false,
  });
  assert.equal(args[args.indexOf("--files") + 1], "@/t/files.txt");
  assert.equal(args.includes("a,b.py"), false);
});

test("quando serve il file elenco", () => {
  assert.equal(serveElenco("pkg/app.py"), false);
  assert.equal(serveElenco("cartella con spazi/a b.py"), false);
  assert.equal(serveElenco("a,b.py"), true);
  assert.equal(serveElenco("@a.py"), true);
  assert.equal(serveElenco("-a.py"), true);
  assert.equal(serveElenco(" a.py"), true);
  assert.equal(percorsoImpossibile("a\nb.py"), true);
  assert.equal(percorsoImpossibile("a.py"), false);
});

test("un nome di file con caratteri da shell resta un solo argomento, intatto", () => {
  const nome = "x & del C:\\ ; $(rm -rf ~) `id` | a.py";
  const args = argomentiScansione({
    argomenti: [],
    radice: "/p",
    modo: { tipo: "file", relativo: nome },
    out: "/t/r",
    strumenti: "",
    nonFidato: false,
  });
  assert.equal(args[args.indexOf("--files") + 1], nome);
});

test("al salvataggio gli strumenti veloci; nei comandi tcv.strumenti, vuoto = tutti", () => {
  assert.equal(strumentiPer(true, "", ""), STRUMENTI_VELOCI);
  assert.equal(strumentiPer(true, "trivy,osv", ""), STRUMENTI_VELOCI); // tcv.strumenti vale per i comandi
  assert.equal(strumentiPer(true, "", " ruff , secrets "), "ruff,secrets");
  assert.equal(strumentiPer(false, "", "ruff"), "");
  assert.equal(strumentiPer(false, "bandit, ruff", ""), "bandit,ruff");
  const args = argomentiScansione({
    argomenti: [],
    radice: "/p",
    modo: { tipo: "file", relativo: "a.py" },
    out: "/t/r",
    strumenti: strumentiPer(true, "", ""),
    nonFidato: false,
  });
  assert.deepEqual(args.slice(2, 4), ["--files", "a.py"]);
  assert.equal(args[args.indexOf("--only") + 1], STRUMENTI_VELOCI);
});

test("tutto il progetto: niente --files ne' --changed", () => {
  assert.deepEqual(
    argomentiScansione({ argomenti: ["-P", "-m", "tcv.cli"], radice: "/p", modo: { tipo: "tutto" }, out: "/t/r", strumenti: "", nonFidato: false }),
    ["-P", "-m", "tcv.cli", "scan", "/p", "--format", "json", "--out", "/t/r", "--no-history", "--quiet"],
  );
});

test("percorso relativo con / ; fuori dalla radice -> undefined", () => {
  assert.equal(percorsoRelativo("C:\\p", "C:\\p\\pkg\\a.py", path.win32), "pkg/a.py");
  assert.equal(percorsoRelativo("C:\\p", "c:\\P\\pkg\\a.py", path.win32), "pkg/a.py");
  assert.equal(percorsoRelativo("C:\\p", "C:\\altro\\a.py", path.win32), undefined);
  assert.equal(percorsoRelativo("C:\\p", "D:\\p\\a.py", path.win32), undefined);
  assert.equal(percorsoRelativo("C:\\p", "C:\\p", path.win32), undefined);
  assert.equal(percorsoRelativo("C:\\p", "C:\\p\\..x\\a.py", path.win32), "..x/a.py");
  assert.equal(percorsoRelativo("/p", "/p/src/a.py", path.posix), "src/a.py");
  assert.equal(percorsoRelativo("/p", "/q/a.py", path.posix), undefined);
});

test("strumenti normalizzati e riga di comando da mostrare", () => {
  assert.equal(normalizzaStrumenti(""), "");
  assert.equal(normalizzaStrumenti(" , "), "");
  assert.equal(normalizzaStrumenti("ruff"), "ruff");
  assert.equal(mostraComando("tcv", ["scan", "C:\\a b", "--quiet"]), 'tcv scan "C:\\a b" --quiet');
});
