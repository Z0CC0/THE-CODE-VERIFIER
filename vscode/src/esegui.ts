/**
 * Avvio di tcv come processo figlio, senza shell, con possibilita' di annullarlo.
 * Niente "vscode" qui: solo Node.
 */

import { execFile, spawn } from "node:child_process";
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

export function avvia(comando: string, argomenti: readonly string[], cwd: string): Processo {
  let annullato = false;
  const suWindows = process.platform === "win32";

  // tcv: ignore[detect-child-process] spawn senza shell, con gli argomenti in un elenco: niente da interpretare
  const figlio = spawn(comando, [...argomenti], {
    cwd,
    shell: false,
    windowsHide: true,
    // Fuori da Windows un gruppo di processi proprio, per chiudere anche i figli.
    detached: !suWindows,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, PYTHONIOENCODING: "utf-8", NO_COLOR: "1" },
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
