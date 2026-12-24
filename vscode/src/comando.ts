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
  | { tipo: "cambiati" };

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
  } else {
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

/**
 * Messaggio d'errore se `comando` non si puo' avviare senza shell, altrimenti undefined.
 * Node rifiuta .cmd e .bat senza shell (e una shell non la vogliamo).
 */
export function problemaComando(comando: string): string | undefined {
  const c = comando.trim();
  if (c === "") {
    return "L'impostazione tcv.comando e' vuota: indica il programma tcv o il python dove e' installato TCV.";
  }
  const estensione = /\.(cmd|bat|ps1)$/i.exec(c);
  if (estensione) {
    const tipo = estensione[1]!.toLowerCase();
    return (
      `tcv.comando punta a uno script .${tipo} (${c}): l'estensione avvia i programmi senza shell, ` +
      `cosi' un nome di file non puo' diventare un comando, e senza shell uno script .${tipo} non parte. ` +
      `Metti in tcv.comando il python dove e' installato TCV ` +
      `(es. C:\\percorso\\.venv\\Scripts\\python.exe) e in tcv.argomenti ["-m", "tcv"].`
    );
  }
  return undefined;
}

/** Riga di comando leggibile per il canale di uscita (solo da mostrare, mai da eseguire). */
export function mostraComando(comando: string, argomenti: readonly string[]): string {
  return [comando, ...argomenti]
    .map((a) => (a === "" || /[\s"'&|<>^%;`$()]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))
    .join(" ");
}
