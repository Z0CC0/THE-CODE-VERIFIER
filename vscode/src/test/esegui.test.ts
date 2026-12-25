import { strict as assert } from "node:assert";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { avvia, trovaProgramma } from "../esegui";

const suWindows = process.platform === "win32";

/** Una cartella provvisoria con un programma finto che si chiama `nome`. */
function cartellaConProgramma(nome: string): string {
  const cartella = fs.mkdtempSync(path.join(os.tmpdir(), "tcv-esegui-"));
  if (suWindows) {
    // un vero .exe di Windows, innocuo: hostname stampa il nome del computer
    const sistema = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "hostname.exe");
    fs.copyFileSync(sistema, path.join(cartella, `${nome}.exe`));
  } else {
    fs.writeFileSync(path.join(cartella, nome), "#!/bin/sh\necho finto\n", { mode: 0o755 });
  }
  return cartella;
}

test("trovaProgramma: mai nella cartella di lavoro, solo nelle cartelle assolute del PATH", () => {
  const cartella = cartellaConProgramma("tcvfinto");
  const prima = process.cwd();
  try {
    process.chdir(cartella);
    const sep = suWindows ? ";" : ":";
    assert.equal(trovaProgramma("tcvfinto", ["", ".", "relativa"].join(sep)), undefined);
    const atteso = path.join(cartella, suWindows ? "tcvfinto.exe" : "tcvfinto");
    assert.equal(trovaProgramma("tcvfinto", ["", cartella].join(sep)), atteso);
    // un percorso dato dalla persona resta com'e'
    assert.equal(trovaProgramma(atteso, ""), atteso);
  } finally {
    process.chdir(prima);
    fs.rmSync(cartella, { recursive: true, force: true });
  }
});

test("trovaProgramma su Windows: .com e .exe, niente .cmd senza shell", () => {
  const cartella = fs.mkdtempSync(path.join(os.tmpdir(), "tcv-esegui-"));
  try {
    fs.writeFileSync(path.join(cartella, "solocmd.cmd"), "@echo off\r\n");
    fs.writeFileSync(path.join(cartella, "programma.exe"), "");
    assert.equal(trovaProgramma("solocmd", cartella, "win32"), undefined);
    assert.equal(trovaProgramma("programma", cartella, "win32"), path.win32.join(cartella, "programma.exe"));
  } finally {
    fs.rmSync(cartella, { recursive: true, force: true });
  }
});

test("avvia: un tcv.exe nella cartella di lavoro (il progetto aperto) non parte", { skip: !suWindows }, async () => {
  const cartella = cartellaConProgramma("tcvfinto");
  try {
    const esito = await avvia("tcvfinto", [], cartella).esito;
    assert.equal(esito.erroreAvvio?.code, "ENOENT");
    assert.equal(esito.stdout, "");
  } finally {
    fs.rmSync(cartella, { recursive: true, force: true });
  }
});
