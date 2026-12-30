import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { avvia } from "../esegui";
import { discoVero, trovaTcv as trovaTcvIn, type Ambiente, type Disco, type Trovato } from "../trova";
import { italiano } from "./italiano";

const suWindows = process.platform === "win32";

/** I messaggi si controllano in italiano: cosi' passano anche da l10n/bundle.l10n.it.json. */
function trovaTcv(comando: string, argomenti: readonly string[], amb: Ambiente, d: Disco): Trovato {
  return trovaTcvIn(comando, argomenti, amb, d, italiano);
}

/** Un disco finto: i file che ci sono e il loro testo. Le maiuscole su Windows non contano. */
function disco(file: Record<string, string>): Disco {
  const norma = (p: string): string => path.win32.normalize(p).toLowerCase();
  const tutti = new Map(Object.entries(file).map(([p, t]) => [norma(p), t]));
  return {
    file: (p) => tutti.has(norma(p)),
    cartella: (p) => [...tutti.keys()].some((k) => k.startsWith(norma(p) + "\\")),
    leggi: (p) => tutti.get(norma(p)),
  };
}

function win(env: Record<string, string> = {}): Ambiente {
  return { piattaforma: "win32", env: { PATH: "C:\\Windows\\System32", ...env }, casa: "C:\\Users\\io" };
}

/** Una cartella di TCV scaricato: tcv.cmd, src\tcv\cli.py e (se `venv`) .venv\Scripts\python.exe. */
function tcvIn(cartella: string, venv = true): Record<string, string> {
  const out: Record<string, string> = {
    [`${cartella}\\tcv.cmd`]: "@echo off",
    [`${cartella}\\src\\tcv\\cli.py`]: "",
  };
  if (venv) {
    out[`${cartella}\\.venv\\Scripts\\python.exe`] = "";
  }
  return out;
}

test("tcv.comando = il tcv.cmd di TCV: il python di .venv con -P -m tcv.cli e PYTHONPATH verso src", () => {
  const t = trovaTcv("C:\\TCV\\tcv.cmd", ["--lang", "en"], win({ PYTHONPATH: "C:\\altro" }), disco(tcvIn("C:\\TCV")));
  assert.ok(t.ok);
  assert.equal(t.avvio.programma, "C:\\TCV\\.venv\\Scripts\\python.exe");
  assert.deepEqual(t.avvio.argomenti, ["-P", "-m", "tcv.cli", "--lang", "en"]);
  assert.deepEqual(t.avvio.env, { PYTHONPATH: "C:\\TCV\\src;C:\\altro", PYTHONUTF8: "1" });
  assert.match(t.avvio.origine, /\.venv/);
  // anche fra virgolette (copiato da Esplora risorse)
  const v = trovaTcv('"C:\\TCV\\tcv.cmd"', [], win(), disco(tcvIn("C:\\TCV")));
  assert.ok(v.ok && v.avvio.programma.endsWith("python.exe"));
});

test("tcv.cmd senza .venv: TCV_PYTHON, poi python dal PATH (mai WindowsApps, mai una cartella relativa)", () => {
  const file = { ...tcvIn("C:\\TCV", false), "C:\\Py\\python.exe": "", "C:\\Users\\io\\AppData\\Local\\Microsoft\\WindowsApps\\python.exe": "", ".\\python.exe": "" };
  const conTcvPython = trovaTcv("C:\\TCV\\tcv.cmd", [], win({ TCV_PYTHON: "C:\\Py\\python.exe" }), disco(file));
  assert.ok(conTcvPython.ok && conTcvPython.avvio.programma === "C:\\Py\\python.exe");
  const amb = win({ PATH: ".;C:\\Users\\io\\AppData\\Local\\Microsoft\\WindowsApps;C:\\Py" });
  const dalPath = trovaTcv("C:\\TCV\\tcv.cmd", [], amb, disco(file));
  assert.ok(dalPath.ok && dalPath.avvio.programma === "C:\\Py\\python.exe");
  const senza = trovaTcv("C:\\TCV\\tcv.cmd", [], win({ PATH: ".;C:\\Users\\io\\AppData\\Local\\Microsoft\\WindowsApps" }), disco(file));
  assert.ok(!senza.ok);
  assert.match(senza.errore, /non trovo un Python/);
});

test("script che non sono il tcv.cmd di TCV: rifiutati con la spiegazione", () => {
  const file = { "C:\\x\\tcv.cmd": "", "C:\\x\\a.bat": "", ...tcvIn("C:\\TCV") };
  for (const c of ["C:\\x\\tcv.cmd", "C:\\x\\a.bat", "tcv.BAT", "x.ps1", "C:\\TCV\\tcv.ps1"]) {
    const t = trovaTcv(c, [], win(), disco(file));
    assert.ok(!t.ok, c);
    assert.match(t.errore, /senza shell/);
    assert.match(t.errore, /tcv\.cmd di TCV/);
  }
  const vuoto = trovaTcv("  ", [], win(), disco(file));
  assert.ok(!vuoto.ok && /vuota/.test(vuoto.errore));
});

test("tcv (default): tcv.exe nel PATH, poi tcv.cmd nel PATH, poi i posti noti, poi la skill di Claude Code", () => {
  const pip = trovaTcv("tcv", [], win({ PATH: "C:\\Pip\\Scripts;C:\\TCV" }), disco({ "C:\\Pip\\Scripts\\tcv.exe": "", ...tcvIn("C:\\TCV") }));
  assert.ok(pip.ok && pip.avvio.programma === "C:\\Pip\\Scripts\\tcv.exe" && pip.avvio.argomenti.length === 0);

  const nelPath = trovaTcv("tcv", [], win({ PATH: "C:\\TCV" }), disco(tcvIn("C:\\TCV")));
  assert.ok(nelPath.ok && nelPath.avvio.programma === "C:\\TCV\\.venv\\Scripts\\python.exe");

  const desktop = trovaTcv("tcv", [], win(), disco(tcvIn("C:\\Users\\io\\Desktop\\THE-CODE-VERIFIER")));
  assert.ok(desktop.ok);
  assert.equal(desktop.avvio.env.PYTHONPATH, "C:\\Users\\io\\Desktop\\THE-CODE-VERIFIER\\src");

  const repos = trovaTcv("tcv", [], win(), disco(tcvIn("C:\\Users\\io\\source\\repos\\THE-CODE-VERIFIER")));
  assert.ok(repos.ok);

  const skill = "---\nname: the-code-verifier\n---\n# THE CODE VERIFIER\n\n- Cartella di TCV su questo computer: `D:\\Strumenti\\TCV`\n";
  const daSkill = trovaTcv("tcv", [], win({ CLAUDE_CONFIG_DIR: "C:\\cfg" }),
    disco({ "C:\\cfg\\skills\\the-code-verifier\\SKILL.md": skill, ...tcvIn("D:\\Strumenti\\TCV") }));
  assert.ok(daSkill.ok && daSkill.avvio.programma === "D:\\Strumenti\\TCV\\.venv\\Scripts\\python.exe");
});

test("TCV da nessuna parte: l'errore dice dove ha cercato e cosa mettere in tcv.comando", () => {
  // un tcv.cmd che non e' di TCV (niente src\tcv accanto) non conta
  const t = trovaTcv("tcv", [], win({ PATH: "C:\\x" }), disco({ "C:\\x\\tcv.cmd": "" }));
  assert.ok(!t.ok);
  assert.match(t.errore, /Non trovo TCV/);
  assert.match(t.errore, /Desktop\\THE-CODE-VERIFIER/);
  assert.match(t.errore, /tcv\.comando/);
  const altro = trovaTcv("tcvx", [], win(), disco({}));
  assert.ok(!altro.ok && /tcvx/.test(altro.errore));
  const mancante = trovaTcv("C:\\no\\python.exe", [], win(), disco({}));
  assert.ok(!mancante.ok && /non c'e'/.test(mancante.errore));
});

test("macOS e Linux: tcv.sh parte da solo, senza shell", () => {
  const amb: Ambiente = { piattaforma: "linux", env: { PATH: "/usr/bin" }, casa: "/home/io" };
  const file = new Set(["/home/io/THE-CODE-VERIFIER/tcv.sh", "/home/io/THE-CODE-VERIFIER/src/tcv/cli.py"]);
  const d: Disco = { file: (p) => file.has(p), cartella: () => false, leggi: () => undefined };
  const t = trovaTcv("tcv", [], amb, d);
  assert.ok(t.ok);
  assert.equal(t.avvio.programma, "/home/io/THE-CODE-VERIFIER/tcv.sh");
  assert.deepEqual(t.avvio.env, {});
});

/** Il python vero del PATH, se c'e' (per la prova dal vivo). */
function pythonVero(): string | undefined {
  const r = spawnSync("python", ["-c", "import sys; print(sys.executable)"], { encoding: "utf8", windowsHide: true });
  const p = r.status === 0 ? r.stdout.trim() : "";
  return p && fs.existsSync(p) ? p : undefined;
}

test("dal vivo: un tcv.cmd finto parte come lo avvierebbe tcv.cmd, senza shell", { skip: !suWindows || !pythonVero() }, async () => {
  const radice = fs.mkdtempSync(path.join(os.tmpdir(), "tcv-trova-"));
  try {
    const tcvDir = path.join(radice, "THE CODE VERIFIER & co");
    fs.mkdirSync(path.join(tcvDir, "src", "tcv"), { recursive: true });
    fs.writeFileSync(path.join(tcvDir, "tcv.cmd"), "@echo off\r\nexit /b 99\r\n");
    fs.writeFileSync(path.join(tcvDir, "src", "tcv", "__init__.py"), "");
    fs.writeFileSync(
      path.join(tcvDir, "src", "tcv", "cli.py"),
      "import json, os, sys\nprint(json.dumps({'argv': sys.argv[1:], 'utf8': os.environ.get('PYTHONUTF8'), " +
        "'regole': os.environ.get('TCV_REGOLE_INCLUSE'), 'cwd_in_path': os.getcwd() in sys.path}))\n",
    );
    const python = pythonVero()!;
    const amb: Ambiente = { piattaforma: "win32", env: { ...process.env, PATH: path.dirname(python), TCV_PYTHON: "" }, casa: radice };
    const t = trovaTcv(path.join(tcvDir, "tcv.cmd"), [], amb, discoVero);
    assert.ok(t.ok, t.ok ? "" : t.errore);
    const lavoro = fs.mkdtempSync(path.join(os.tmpdir(), "tcv-lavoro-"));
    const esito = await avvia(t.avvio.programma, [...t.avvio.argomenti, "scan", "a & b.py"], lavoro, {
      ...t.avvio.env,
      TCV_REGOLE_INCLUSE: "1",
    }).esito;
    fs.rmSync(lavoro, { recursive: true, force: true });
    assert.equal(esito.codice, 0, esito.stderr);
    const uscita = JSON.parse(esito.stdout) as { argv: string[]; utf8: string; regole: string; cwd_in_path: boolean };
    assert.deepEqual(uscita.argv, ["scan", "a & b.py"]);
    assert.equal(uscita.utf8, "1");
    assert.equal(uscita.regole, "1");
    assert.equal(uscita.cwd_in_path, false);
  } finally {
    fs.rmSync(radice, { recursive: true, force: true });
  }
});
