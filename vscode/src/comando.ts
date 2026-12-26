/**
 * Costruzione della riga di comando di `tcv scan`.
 *
 * Modulo puro (niente "vscode"), collaudato con `node --test`.
 * Gli argomenti finiscono in child_process.spawn con shell: false, uno per
 * elemento: nessun nome di file viene mai letto da una shell.
 */

import * as path from "node:path";

export type Modo =
  /** Un file solo. `elenco`: file con un percorso per riga, usato per i nomi strani. */
  | { tipo: "file"; relativo: string; elenco?: string }
  | { tipo: "cambiati" }
  /** Tutto il progetto: la verifica completa. */
  | { tipo: "tutto" };

/**
 * Gli strumenti veloci, gli stessi dell'hook dei commit e dell'hook di Claude Code (FAST_TOOLS in src/tcv/hooks.py:
 * un collaudo Python controlla che restino uguali). Al salvataggio, con tcv.strumentiAlSalvataggio vuoto, girano
 * questi: qualche secondo invece dei minuti di tutti gli strumenti.
 */
export const STRUMENTI_VELOCI =
  "opengrep,bandit,ruff,gitleaks,secrets,flow,supplychain,logic,supabase,web,crittografia,tauri,discord";

export interface OpzioniScansione {
  /** Argomenti fissi prima di `scan` (tcv.argomenti, es. ["-m", "tcv"]). */
  argomenti: readonly string[];
  radice: string;
  modo: Modo;
  /** Cartella dove tcv scrive report.json. */
  out: string;
  /** tcv.strumenti: elenco separato da virgole, vuoto = tutti. */
  strumenti: string;
  nonFidato: boolean;
}

/**
 * Gli strumenti da passare a `--only` ("" = tutti). Al salvataggio: tcv.strumentiAlSalvataggio, vuoto = gli
 * strumenti veloci; nei comandi (verifica del file, dei file cambiati, del progetto): tcv.strumenti, vuoto = tutti.
 */
export function strumentiPer(salvataggio: boolean, strumenti: string, strumentiAlSalvataggio: string): string {
  if (!salvataggio) {
    return normalizzaStrumenti(strumenti);
  }
  return normalizzaStrumenti(strumentiAlSalvataggio) || STRUMENTI_VELOCI;
}

/** " secrets , flow,, bandit " -> "secrets,flow,bandit" */
export function normalizzaStrumenti(valore: string): string {
  return valore
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "")
    .join(",");
}

/**
 * true se il percorso non si puo' passare cosi' com'e' a `--files`:
 * tcv divide il valore sulle virgole, legge `@x` come elenco in un file,
 * argparse scambia per un'opzione un valore che comincia con "-",
 * e tcv toglie gli spazi in testa e in coda.
 */
export function serveElenco(relativo: string): boolean {
  return (
    relativo.includes(",") ||
    relativo.startsWith("@") ||
    relativo.startsWith("-") ||
    relativo !== relativo.trim()
  );
}

/** Un nome con un a capo non si puo' passare a tcv in nessun modo. */
export function percorsoImpossibile(relativo: string): boolean {
  return /[\r\n]/.test(relativo);
}

export function argomentiScansione(o: OpzioniScansione): string[] {
  const args = [...o.argomenti, "scan", o.radice];
  if (o.modo.tipo === "file") {
    args.push("--files", o.modo.elenco !== undefined ? `@${o.modo.elenco}` : o.modo.relativo);
  } else if (o.modo.tipo === "cambiati") {
    args.push("--changed");
  }
  args.push("--format", "json", "--out", o.out, "--no-history", "--quiet");
  const strumenti = normalizzaStrumenti(o.strumenti);
  if (strumenti !== "") {
    args.push("--only", strumenti);
  }
  if (o.nonFidato) {
    args.push("--untrusted");
  }
  return args;
}

/**
 * Percorso di `file` relativo a `radice`, con "/" come separatore;
 * undefined se `file` non sta dentro `radice` (o coincide con essa).
 */
export function percorsoRelativo(
  radice: string,
  file: string,
  p: Pick<typeof path, "relative" | "isAbsolute" | "sep"> = path,
): string | undefined {
  const rel = p.relative(radice, file);
  if (rel === "" || rel === ".." || rel.startsWith(`..${p.sep}`) || p.isAbsolute(rel)) {
    return undefined;
  }
  return rel.split(p.sep).join("/");
}

/** Riga di comando leggibile per il canale di uscita (solo da mostrare, mai da eseguire). */
export function mostraComando(comando: string, argomenti: readonly string[]): string {
  return [comando, ...argomenti]
    .map((a) => (a === "" || /[\s"'&|<>^%;`$()]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))
    .join(" ");
}
