/**
 * Avvio di tcv come processo figlio, senza shell, con possibilita' di annullarlo.
 * Niente "vscode" qui: solo Node.
 */

import { execFile, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

/** Oltre questa quantita' di testo (per flusso) si tiene solo l'inizio. */
const MAX_TESTO = 1024 * 1024;

export interface Esito {
  /** Codice d'uscita; null se il processo e' stato chiuso da un segnale o non e' partito. */
  codice: number | null;
  stdout: string;
  stderr: string;
  annullato: boolean;
  /** Presente se il programma non e' partito (es. ENOENT: non trovato). */
  erroreAvvio?: NodeJS.ErrnoException;
}

export interface Processo {
  readonly esito: Promise<Esito>;
  /** Chiude il processo e i suoi figli (gli strumenti che tcv ha lanciato). */
  annulla(): void;
}

/**
 * Il percorso del programma da lanciare. Un nome senza cartella si cerca solo nelle cartelle assolute del PATH:
 * Node su Windows guarderebbe prima nella cartella di lavoro, e un tcv.exe messo nella cartella aperta partirebbe
 * al posto di TCV. Su Windows, senza shell, partono solo .com ed .exe (lo stesso ordine di Node).
 * undefined se non c'e'.
 */
export function trovaProgramma(
  comando: string,
  percorsi: string = process.env.PATH ?? "",
  piattaforma: NodeJS.Platform = process.platform,
): string | undefined {
  const suWindows = piattaforma === "win32";
  const p = suWindows ? path.win32 : path.posix;
  if (comando.includes("/") || (suWindows && comando.includes("\\"))) {
    return comando; // un percorso scelto dalla persona (tcv.comando)
  }
  const estensioni = suWindows ? [...(p.extname(comando) ? [""] : []), ".com", ".exe"] : [""];
  for (const voce of percorsi.split(suWindows ? ";" : ":")) {
    const cartella = voce.trim().replace(/^"(.*)"$/, "$1");
    if (cartella === "" || !p.isAbsolute(cartella)) {
      continue; // "" e "." (e ogni cartella relativa) vogliono dire la cartella di lavoro
    }
    for (const estensione of estensioni) {
      const candidato = p.join(cartella, comando + estensione);
      try {
        const info = fs.statSync(candidato);
        if (info.isFile() && (suWindows || (info.mode & 0o111) !== 0)) {
          return candidato;
        }
      } catch {
        // non c'e': la cartella dopo
      }
    }
  }
  return undefined;
}

/**
 * Avvia `comando`. `cwd` deve stare fuori dal progetto (l'estensione usa la cartella provvisoria della verifica):
 * con `python -m tcv` la cartella di lavoro finisce in sys.path. `envInPiu`: variabili aggiunte a quelle di VS Code
 * (es. PYTHONPATH per TCV avviato come fa tcv.cmd).
 */
export function avvia(
  comando: string,
  argomenti: readonly string[],
  cwd: string,
  envInPiu: Readonly<Record<string, string>> = {},
): Processo {
  let annullato = false;
  const suWindows = process.platform === "win32";

  const programma = trovaProgramma(comando);
  if (programma === undefined) {
    const errore: NodeJS.ErrnoException = Object.assign(new Error(`spawn ${comando} ENOENT`), {
      code: "ENOENT",
      syscall: `spawn ${comando}`,
      path: comando,
    });
    return {
      esito: Promise.resolve({ codice: null, stdout: "", stderr: "", annullato: false, erroreAvvio: errore }),
      annulla: () => undefined,
    };
  }

  // tcv: ignore[detect-child-process] spawn senza shell, con gli argomenti in un elenco: niente da interpretare
  const figlio = spawn(programma, [...argomenti], {
    cwd,
    shell: false,
    windowsHide: true,
    // Fuori da Windows un gruppo di processi proprio, per chiudere anche i figli.
    detached: !suWindows,
    stdio: ["ignore", "pipe", "pipe"],
    // Su Windows anche tcv e i programmi che lancia non cercano i programmi nella cartella di lavoro.
    env: {
      ...process.env,
      ...envInPiu,
      PYTHONIOENCODING: "utf-8",
      NO_COLOR: "1",
      ...(suWindows ? { NoDefaultCurrentDirectoryInExePath: "1" } : {}),
    },
  });

  const esito = new Promise<Esito>((risolvi) => {
    let stdout = "";
    let stderr = "";
    let finito = false;
    const fine = (codice: number | null, erroreAvvio?: NodeJS.ErrnoException): void => {
      if (finito) {
        return;
      }
      finito = true;
      const e: Esito = { codice, stdout, stderr, annullato };
      if (erroreAvvio) {
        e.erroreAvvio = erroreAvvio;
      }
      risolvi(e);
    };
    figlio.stdout.setEncoding("utf8");
    figlio.stderr.setEncoding("utf8");
    figlio.stdout.on("data", (pezzo: string) => {
      if (stdout.length < MAX_TESTO) {
        stdout += pezzo;
      }
    });
    figlio.stderr.on("data", (pezzo: string) => {
      if (stderr.length < MAX_TESTO) {
        stderr += pezzo;
      }
    });
    figlio.on("error", (err: NodeJS.ErrnoException) => fine(null, err));
    figlio.on("close", (codice) => fine(codice));
  });

  const annulla = (): void => {
    if (annullato) {
      return;
    }
    annullato = true;
    const pid = figlio.pid;
    if (pid === undefined || figlio.exitCode !== null || figlio.signalCode !== null) {
      return;
    }
    if (suWindows) {
      // taskkill /T chiude anche i processi figli; percorso assoluto, niente ricerca nel PATH.
      const taskkill = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe");
      execFile(taskkill, ["/pid", String(pid), "/T", "/F"], { windowsHide: true }, (err) => {
        if (err) {
          figlio.kill();
        }
      });
    } else {
      try {
        process.kill(-pid, "SIGTERM");
      } catch {
        figlio.kill("SIGTERM");
      }
    }
  };

  return { esito, annulla };
}
