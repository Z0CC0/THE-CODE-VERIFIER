/**
 * La lingua dei messaggi dell'estensione: inglese, e italiano con VS Code in italiano (l10n/bundle.l10n.it.json).
 *
 * Modulo puro (niente "vscode"): chi scrive un testo per la persona riceve la funzione che lo traduce.
 * extension.ts passa vscode.l10n.t, i collaudi passano `inglese` o il file italiano letto dal disco.
 */

/** Da un testo inglese con i segnaposto {0}, {1}... al testo nella lingua di VS Code, con i valori al loro posto. */
export type Traduci = (testo: string, ...valori: (string | number)[]) => string;

/** I valori al posto dei segnaposto, come fa vscode.l10n.t; un segnaposto senza valore resta com'e'. */
export const inglese: Traduci = (testo, ...valori) =>
  testo.replace(/\{(\d+)\}/g, (segnaposto, n: string) => String(valori[Number(n)] ?? segnaposto));
