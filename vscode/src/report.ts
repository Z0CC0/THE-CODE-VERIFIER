/**
 * Conversione del report di `tcv scan` (report.json) in diagnostiche.
 *
 * Modulo puro: non importa "vscode", cosi' si collauda con `node --test`
 * fuori dall'editor. extension.ts trasforma il risultato in vscode.Diagnostic.
 */

export type Gravita = "critical" | "high" | "medium" | "low" | "info";
export type Livello = "error" | "warning" | "information" | "hint";

/** Dalla piu' grave alla meno grave. */
export const GRAVITA: readonly Gravita[] = ["critical", "high", "medium", "low", "info"];

const LIVELLO: Record<Gravita, Livello> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "information",
  info: "hint",
};

const VERDETTO: Record<string, string> = {
  confirmed: "confermato",
  uncertain: "incerto",
  false_positive: "falso positivo",
};

export interface Collegamento {
  /** Relativo alla radice analizzata, separatore "/". */
  path: string;
  /** Riga da 0. */
  line: number;
  message: string;
}

export interface DiagnosticaPura {
  /** Relativo alla radice analizzata, separatore "/". */
  path: string;
  /** Riga da 0 (0 quando il report non la indica). */
  line: number;
  livello: Livello;
  gravita: Gravita;
  message: string;
  /** `<tool>/<rule_id>` */
  code: string;
  source: "TCV";
  /** I passi di `trace`: da dove entrano i dati fino al punto pericoloso. */
  related: Collegamento[];
  fingerprint: string | null;
}

export interface AvvisoSenzaFile {
  code: string;
  gravita: Gravita;
  message: string;
}

export interface StrumentoFallito {
  name: string;
  detail: string;
}

export interface Conversione {
  /** Chiave: percorso relativo con "/"; valori ordinati per riga e gravita'. */
  perFile: Map<string, DiagnosticaPura[]>;
  /** Avvisi attivi senza `path`: l'editor non sa dove metterli. */
  senzaFile: AvvisoSenzaFile[];
  /** Avvisi lasciati fuori perche' soppressi o sotto la gravita' minima. */
  scartati: number;
  strumentiFalliti: StrumentoFallito[];
  avvertimenti: string[];
  /** Cartella analizzata secondo il report (campo `root`), se c'e'. */
  root: string | null;
}

export function eGravita(valore: unknown): valore is Gravita {
  return typeof valore === "string" && (GRAVITA as readonly string[]).includes(valore);
}

/** true se `gravita` e' almeno grave quanto `minima`. */
export function almeno(gravita: Gravita, minima: Gravita): boolean {
  return GRAVITA.indexOf(gravita) <= GRAVITA.indexOf(minima);
}

function testo(valore: unknown): string {
  return typeof valore === "string" ? valore : "";
}

function oggetto(valore: unknown): Record<string, unknown> | null {
  return typeof valore === "object" && valore !== null && !Array.isArray(valore)
    ? (valore as Record<string, unknown>)
    : null;
}

/** "pkg\\a.py", "./pkg/a.py" -> "pkg/a.py"; vuoto o non testo -> null. */
export function normalizzaPercorso(valore: unknown): string | null {
  if (typeof valore !== "string") {
    return null;
  }
  let p = valore.trim().replace(/\\/g, "/");
  while (p.startsWith("./")) {
    p = p.slice(2);
  }
  return p === "" ? null : p;
}

/** Riga da 1 del report -> riga da 0; mancante o non valida -> 0. */
export function rigaDaZero(valore: unknown): number {
  return typeof valore === "number" && Number.isInteger(valore) && valore >= 1 ? valore - 1 : 0;
}

function messaggio(f: Record<string, unknown>, code: string): string {
  let m = testo(f.message).trim() || code;
  const review = oggetto(f.review);
  if (review) {
    const v = testo(review.verdict);
    const reason = testo(review.reason).trim();
    if (v) {
      m += ` — revisione: ${VERDETTO[v] ?? v}${reason ? ` (${reason})` : ""}`;
    }
  }
  return m;
}

function passi(trace: unknown, percorsoAvviso: string | null): Collegamento[] {
  if (!Array.isArray(trace)) {
    return [];
  }
  const out: Collegamento[] = [];
  for (const passo of trace) {
    if (!Array.isArray(passo)) {
      continue;
    }
    const p = normalizzaPercorso(passo[0]) ?? percorsoAvviso;
    if (p === null) {
      continue;
    }
    out.push({ path: p, line: rigaDaZero(passo[1]), message: testo(passo[2]) || "passo" });
  }
  return out;
}

/**
 * Trasforma il contenuto di report.json nelle diagnostiche da mostrare.
 * Tiene solo gli avvisi con `status` "active" e gravita' almeno `gravitaMinima`.
 * Lancia un Error se `report` non ha la forma di un report di TCV.
 */
export function convertiReport(report: unknown, gravitaMinima: Gravita = "low"): Conversione {
  const r = oggetto(report);
  if (!r || !Array.isArray(r.findings)) {
    throw new Error("report.json non ha la lista 'findings': non sembra un report di tcv scan");
  }

  const perFile = new Map<string, DiagnosticaPura[]>();
  const senzaFile: AvvisoSenzaFile[] = [];
  let scartati = 0;

  for (const voce of r.findings) {
    const f = oggetto(voce);
    if (!f) {
      continue;
    }
    if (testo(f.status) !== "active") {
      scartati++;
      continue;
    }
    const gravita: Gravita = eGravita(f.severity) ? f.severity : "info";
    if (!almeno(gravita, gravitaMinima)) {
      scartati++;
      continue;
    }
    const code = `${testo(f.tool) || "tcv"}/${testo(f.rule_id) || "?"}`;
    const message = messaggio(f, code);
    const path = normalizzaPercorso(f.path);
    if (path === null) {
      senzaFile.push({ code, gravita, message });
      continue;
    }
    const d: DiagnosticaPura = {
      path,
      line: rigaDaZero(f.line),
      livello: LIVELLO[gravita],
      gravita,
      message,
      code,
      source: "TCV",
      related: passi(f.trace, path),
      fingerprint: typeof f.fingerprint === "string" ? f.fingerprint : null,
    };
    const lista = perFile.get(path);
    if (lista) {
      lista.push(d);
    } else {
      perFile.set(path, [d]);
    }
  }

  for (const lista of perFile.values()) {
    lista.sort((a, b) => a.line - b.line || GRAVITA.indexOf(a.gravita) - GRAVITA.indexOf(b.gravita));
  }

  const strumentiFalliti: StrumentoFallito[] = [];
  if (Array.isArray(r.tools)) {
    for (const voce of r.tools) {
      const t = oggetto(voce);
      if (t && testo(t.state) === "failed") {
        strumentiFalliti.push({ name: testo(t.name) || "?", detail: testo(t.detail) });
      }
    }
  }

  const avvertimenti = Array.isArray(r.warnings)
    ? r.warnings.map((w) => (typeof w === "string" ? w : JSON.stringify(w)))
    : [];

  return {
    perFile,
    senzaFile,
    scartati,
    strumentiFalliti,
    avvertimenti,
    root: typeof r.root === "string" ? r.root : null,
  };
}

/** Numero totale di diagnostiche in una conversione. */
export function conta(c: Conversione): number {
  let n = 0;
  for (const lista of c.perFile.values()) {
    n += lista.length;
  }
  return n;
}
