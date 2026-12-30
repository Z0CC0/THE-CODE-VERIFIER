/**
 * Dove sta TCV e come si avvia, senza shell.
 *
 * Su Windows TCV si usa spesso dal repository scaricato, con `tcv.cmd`: uno script che Node non avvia senza shell
 * (e una shell non la vogliamo: un nome di file non deve mai diventare un comando). Allora si fa cio' che fa
 * `tcv.cmd`: il Python di `.venv` accanto a lui (poi TCV_PYTHON, poi python dal PATH), `-P -m tcv.cli`, PYTHONPATH
 * verso la sua cartella `src` e PYTHONUTF8=1.
 *
 * Modulo puro (niente "vscode"): il disco, l'ambiente e la traduzione dei messaggi arrivano come parametri, cosi' si
 * collauda con `node --test`.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import type { Traduci } from "./lingua";

export interface Disco {
  /** true se `p` e' un file. */
  file(p: string): boolean;
  /** true se `p` e' una cartella. */
  cartella(p: string): boolean;
  /** Il testo di un file, undefined se non si legge. */
  leggi(p: string): string | undefined;
}

export const discoVero: Disco = {
  file: (p) => {
    try {
      return fs.statSync(p).isFile();
    } catch {
      return false;
    }
  },
  cartella: (p) => {
    try {
      return fs.statSync(p).isDirectory();
    } catch {
      return false;
    }
  },
  leggi: (p) => {
    try {
      return fs.readFileSync(p, "utf8");
    } catch {
      return undefined;
    }
  },
};

export interface Ambiente {
  piattaforma: NodeJS.Platform;
  /** Variabili d'ambiente (PATH, TCV_PYTHON, CLAUDE_CONFIG_DIR, PYTHONPATH...). */
  env: Readonly<Record<string, string | undefined>>;
  /** La cartella dell'utente. */
  casa: string;
}

export function ambienteVero(): Ambiente {
  return { piattaforma: process.platform, env: process.env, casa: os.homedir() };
}

/** Come avviare TCV: il programma, gli argomenti da mettere prima di `scan`, le variabili d'ambiente in piu'. */
export interface Avvio {
  programma: string;
  argomenti: string[];
  env: Record<string, string>;
  /** Per il canale di uscita: da dove viene (es. "C:\\TCV\\tcv.cmd, con il python di .venv"). */
  origine: string;
}

export type Trovato = { ok: true; avvio: Avvio } | { ok: false; errore: string };

function percorsi(amb: Ambiente): typeof path.win32 {
  return amb.piattaforma === "win32" ? path.win32 : path.posix;
}

/**
 * Un programma nelle cartelle assolute del PATH (mai nella cartella di lavoro: "" e "." la vorrebbero dire).
 * Su Windows solo .com ed .exe, come fa Node senza shell; `estensioni` le cambia (es. [".cmd"]).
 */
export function nelPath(nome: string, amb: Ambiente, disco: Disco, estensioni?: readonly string[]): string[] {
  const suWindows = amb.piattaforma === "win32";
  const p = percorsi(amb);
  const ext = estensioni ?? (suWindows ? [...(p.extname(nome) ? [""] : []), ".com", ".exe"] : [""]);
  const out: string[] = [];
  for (const voce of (amb.env.PATH ?? amb.env.Path ?? "").split(suWindows ? ";" : ":")) {
    const cartella = voce.trim().replace(/^"(.*)"$/, "$1");
    if (cartella === "" || !p.isAbsolute(cartella)) {
      continue;
    }
    // Gli alias di Microsoft Store (WindowsApps\python.exe) aprono lo Store invece di Python.
    if (suWindows && /[\\/]Microsoft[\\/]WindowsApps[\\/]?$/i.test(cartella)) {
      continue;
    }
    for (const e of ext) {
      const candidato = p.join(cartella, nome + e);
      if (disco.file(candidato)) {
        out.push(candidato);
      }
    }
  }
  return out;
}

/** true se `lanciatore` (tcv.cmd o tcv.sh) sta nella cartella di TCV: accanto c'e' src/tcv/cli.py. */
export function eLanciatoreDiTcv(lanciatore: string, amb: Ambiente, disco: Disco): boolean {
  const p = percorsi(amb);
  return disco.file(lanciatore) && disco.file(p.join(p.dirname(lanciatore), "src", "tcv", "cli.py"));
}

/** I posti dove di solito sta il repository di TCV scaricato, e quelli scritti nella skill di Claude Code. */
export function postiNoti(amb: Ambiente, disco: Disco): string[] {
  const p = percorsi(amb);
  const nome = amb.piattaforma === "win32" ? "tcv.cmd" : "tcv.sh";
  const cartelle = [
    p.join(amb.casa, "Desktop", "THE-CODE-VERIFIER"),
    p.join(amb.casa, "source", "repos", "THE-CODE-VERIFIER"),
    p.join(amb.casa, "THE-CODE-VERIFIER"),
  ];
  // La skill installata da `tcv claude installa` scrive la cartella di TCV fra apici inversi.
  const claude = amb.env.CLAUDE_CONFIG_DIR || p.join(amb.casa, ".claude");
  const skill = disco.leggi(p.join(claude, "skills", "the-code-verifier", "SKILL.md"));
  for (const m of (skill ?? "").split(/\r?\n/).slice(0, 40).join("\n").matchAll(/`([^`\r\n]+)`/g)) {
    const scritto = m[1]!.trim();
    if (!p.isAbsolute(scritto)) {
      continue;
    }
    if (p.basename(scritto).toLowerCase() === nome) {
      cartelle.push(p.dirname(scritto));
    } else if (disco.cartella(scritto)) {
      cartelle.push(scritto); // la cartella di TCV (il manuale AGENTS.md, un file, non conta)
    }
  }
  const visti = new Set<string>();
  const out: string[] = [];
  for (const c of cartelle) {
    const lanciatore = p.join(c, nome);
    const chiave = amb.piattaforma === "win32" ? lanciatore.toLowerCase() : lanciatore;
    if (!visti.has(chiave)) {
      visti.add(chiave);
      out.push(lanciatore);
    }
  }
  return out;
}

/** Il Python per un tcv.cmd: quello di .venv accanto, poi TCV_PYTHON, poi python dal PATH (l'ordine di tcv.cmd). */
function pythonPer(
  cartella: string,
  amb: Ambiente,
  disco: Disco,
  t: Traduci,
): { python: string; quale: string } | undefined {
  const p = percorsi(amb);
  const venv =
    amb.piattaforma === "win32" ? p.join(cartella, ".venv", "Scripts", "python.exe") : p.join(cartella, ".venv", "bin", "python");
  if (disco.file(venv)) {
    return { python: venv, quale: t("the python of .venv") };
  }
  const scelto = (amb.env.TCV_PYTHON ?? "").trim().replace(/^"(.*)"$/, "$1");
  if (scelto !== "" && p.isAbsolute(scelto) && disco.file(scelto)) {
    return { python: scelto, quale: "TCV_PYTHON" };
  }
  const dalPath = nelPath(amb.piattaforma === "win32" ? "python" : "python3", amb, disco)[0];
  return dalPath ? { python: dalPath, quale: t("python from the PATH") } : undefined;
}

/** Come avvia TCV un tcv.cmd (Windows) o un tcv.sh (che altrove parte da solo, senza shell). */
export function avvioDaLanciatore(lanciatore: string, amb: Ambiente, disco: Disco, t: Traduci): Trovato {
  const p = percorsi(amb);
  if (amb.piattaforma !== "win32") {
    return { ok: true, avvio: { programma: lanciatore, argomenti: [], env: {}, origine: lanciatore } };
  }
  const cartella = p.dirname(lanciatore);
  const py = pythonPer(cartella, amb, disco, t);
  if (!py) {
    return {
      ok: false,
      errore: t(
        "TCV is in {0}, but no Python was found to start it: no {1}, no TCV_PYTHON, no python on the PATH. Create TCV's environment (see its README), or put in tcv.comando the path of a python 3.11 or later and [\"-m\", \"tcv\"] in tcv.argomenti.",
        cartella,
        p.join(cartella, ".venv", "Scripts", "python.exe"),
      ),
    };
  }
  const src = p.join(cartella, "src");
  const prima = amb.env.PYTHONPATH;
  return {
    ok: true,
    avvio: {
      programma: py.python,
      // -P: la cartella di lavoro non entra in sys.path (come in tcv.cmd)
      argomenti: ["-P", "-m", "tcv.cli"],
      env: { PYTHONPATH: prima ? `${src};${prima}` : src, PYTHONUTF8: "1" },
      origine: t("{0}, with {1} ({2})", lanciatore, py.quale, py.python),
    },
  };
}

function eScript(comando: string): RegExpExecArray | null {
  return /\.(cmd|bat|ps1)$/i.exec(comando);
}

/**
 * Da `tcv.comando` (e `tcv.argomenti`) a cio' che si avvia davvero.
 * - un python o un altro programma: com'e';
 * - il percorso di tcv.cmd di TCV: il suo Python con `-P -m tcv.cli` (vedi avvioDaLanciatore);
 * - `tcv` (il valore di default): tcv.exe nel PATH; se non c'e', tcv.cmd nel PATH o nei posti noti.
 */
export function trovaTcv(
  comando: string,
  argomenti: readonly string[],
  amb: Ambiente,
  disco: Disco,
  t: Traduci,
): Trovato {
  const c = comando.trim().replace(/^"(.*)"$/, "$1");
  const p = percorsi(amb);
  const suWindows = amb.piattaforma === "win32";
  if (c === "") {
    return {
      ok: false,
      errore: t(
        "The tcv.comando setting is empty: give the tcv program, the path of tcv.cmd or the python where TCV is installed.",
      ),
    };
  }
  const conArgomenti = (r: Trovato): Trovato =>
    r.ok ? { ok: true, avvio: { ...r.avvio, argomenti: [...r.avvio.argomenti, ...argomenti] } } : r;

  const script = eScript(c);
  if (script) {
    const tipo = script[1]!.toLowerCase();
    if (suWindows && tipo !== "ps1" && p.isAbsolute(c) && eLanciatoreDiTcv(c, amb, disco)) {
      return conArgomenti(avvioDaLanciatore(c, amb, disco, t));
    }
    return {
      ok: false,
      errore: t(
        "tcv.comando points to a .{0} script ({1}) that is not TCV's tcv.cmd: the extension starts programs without a shell, so a file name can never become a command, and without a shell a .{0} script does not start. Put in tcv.comando the full path of TCV's tcv.cmd (the folder with src\\tcv next to it), or the python where TCV is installed (e.g. C:\\path\\.venv\\Scripts\\python.exe) and [\"-m\", \"tcv\"] in tcv.argomenti.",
        tipo,
        c,
      ),
    };
  }
  const conCartella = c.includes("/") || (suWindows && c.includes("\\"));
  if (conCartella) {
    if (!disco.file(c)) {
      return {
        ok: false,
        errore: t(
          "tcv.comando points to {0}, which does not exist. Put the path of TCV's tcv.cmd or of the python where it is installed.",
          c,
        ),
      };
    }
    return conArgomenti({ ok: true, avvio: { programma: c, argomenti: [], env: {}, origine: c } });
  }
  const trovato = nelPath(c, amb, disco)[0];
  if (trovato) {
    return conArgomenti({ ok: true, avvio: { programma: trovato, argomenti: [], env: {}, origine: trovato } });
  }
  if (c.toLowerCase() !== "tcv") {
    return {
      ok: false,
      errore: t("The program \"{0}\" (tcv.comando) was not found in the folders of the PATH. Put its full path.", c),
    };
  }
  const nome = suWindows ? "tcv.cmd" : "tcv.sh";
  const candidati = [...nelPath("tcv", amb, disco, suWindows ? [".cmd"] : [".sh"]), ...postiNoti(amb, disco)];
  for (const lanciatore of candidati) {
    if (eLanciatoreDiTcv(lanciatore, amb, disco)) {
      return conArgomenti(avvioDaLanciatore(lanciatore, amb, disco, t));
    }
  }
  const posti = postiNoti(amb, disco).map((x) => p.dirname(x));
  return {
    ok: false,
    errore: t(
      "Cannot find TCV: no tcv on the PATH, and no {0} on the PATH or in {1}. Put in tcv.comando the full path of {0} (e.g. {2}), or the python where TCV is installed and [\"-m\", \"tcv\"] in tcv.argomenti.",
      nome,
      posti.join(", "),
      suWindows ? "C:\\...\\THE-CODE-VERIFIER\\tcv.cmd" : "/.../THE-CODE-VERIFIER/tcv.sh",
    ),
  };
}
