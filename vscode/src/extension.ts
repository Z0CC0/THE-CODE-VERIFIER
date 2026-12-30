/**
 * THE CODE VERIFIER per VS Code: lancia `tcv scan` e mostra gli avvisi come diagnostiche.
 */

import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import * as vscode from "vscode";

import {
  argomentiScansione,
  mostraComando,
  percorsoImpossibile,
  percorsoRelativo,
  serveElenco,
  strumentiPer,
  type Modo,
} from "./comando";
import { avvia, type Processo } from "./esegui";
import { convertiReport, eGravita, type Conversione, type DiagnosticaPura, type Gravita } from "./report";
import { ambienteVero, discoVero, trovaTcv } from "./trova";

const NOME = "THE CODE VERIFIER";
const SU_WINDOWS = process.platform === "win32";

const LIVELLI: Record<DiagnosticaPura["livello"], vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
  hint: vscode.DiagnosticSeverity.Hint,
};

interface Impostazioni {
  alSalvataggio: boolean;
  comando: string;
  argomenti: string[];
  strumenti: string;
  strumentiAlSalvataggio: string;
  nonFidato: boolean;
  gravitaMinima: Gravita;
  barraDiStato: boolean;
}

type Risultato = { stato: "ok"; conv: Conversione } | { stato: "errore" } | { stato: "superata" };

let collezione: vscode.DiagnosticCollection;
let canale: vscode.OutputChannel;
let barra: vscode.StatusBarItem;

/** Processo in corso per ogni chiave ("file:<percorso>" o "cambiati:<cartella>"). */
const inCorso = new Map<string, Processo>();
/** Ultima richiesta per ogni chiave: una richiesta piu' nuova rende vecchie le precedenti. */
const turni = new Map<string, object>();
/** Errori gia' mostrati in un riquadro durante i salvataggi (per non ripeterli a ogni salvataggio). */
const erroriMostrati = new Set<string>();
/** Da dove parte TCV, gia' scritto nel canale (lo si scrive una volta, e di nuovo quando cambia). */
let origineScritta = "";
let scansioniAttive = 0;

export function activate(context: vscode.ExtensionContext): void {
  collezione = vscode.languages.createDiagnosticCollection("tcv");
  canale = vscode.window.createOutputChannel(NOME);
  barra = vscode.window.createStatusBarItem("tcv.avvisi", vscode.StatusBarAlignment.Left, 50);
  barra.name = NOME;
  barra.command = "workbench.actions.view.problems";

  context.subscriptions.push(
    collezione,
    canale,
    barra,
    vscode.commands.registerCommand("tcv.verificaFile", verificaFileAperto),
    vscode.commands.registerCommand("tcv.verificaCambiati", verificaCambiati),
    vscode.commands.registerCommand("tcv.verificaProgetto", verificaProgetto),
    vscode.commands.registerCommand("tcv.togliAvvisi", togliAvvisi),
    vscode.workspace.onDidSaveTextDocument(alSalvataggio),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("tcv")) {
        erroriMostrati.clear();
        aggiornaBarra();
      }
    }),
    { dispose: annullaTutto },
  );
  aggiornaBarra();
}

export function deactivate(): void {
  annullaTutto();
}

// ---------------------------------------------------------------- impostazioni

function impostazioni(cartella: vscode.WorkspaceFolder | undefined): Impostazioni {
  const c = vscode.workspace.getConfiguration("tcv", cartella?.uri);
  const argomenti = c.get<unknown>("argomenti", []);
  const gravita = c.get<string>("gravitaMinima", "low");
  return {
    alSalvataggio: c.get<boolean>("alSalvataggio", true),
    comando: (c.get<string>("comando", "tcv") || "").trim(),
    argomenti: Array.isArray(argomenti) ? argomenti.filter((a): a is string => typeof a === "string") : [],
    strumenti: c.get<string>("strumenti", "") || "",
    strumentiAlSalvataggio: c.get<string>("strumentiAlSalvataggio", "") || "",
    // In uno spazio di lavoro non fidato TCV non esegue mai codice del progetto.
    nonFidato: c.get<boolean>("nonFidato", false) || !vscode.workspace.isTrusted,
    gravitaMinima: eGravita(gravita) ? gravita : "low",
    barraDiStato: c.get<boolean>("barraDiStato", true),
  };
}

// ---------------------------------------------------------------- comandi

function alSalvataggio(doc: vscode.TextDocument): void {
  if (doc.uri.scheme !== "file") {
    return;
  }
  const cartella = vscode.workspace.getWorkspaceFolder(doc.uri);
  if (!cartella || !impostazioni(cartella).alSalvataggio) {
    return;
  }
  // File interni di git (es. COMMIT_EDITMSG scritto nell'editor): non sono codice del progetto.
  const relativo = percorsoRelativo(cartella.uri.fsPath, doc.uri.fsPath);
  if (relativo === undefined || /^\.git(\/|$)/i.test(relativo)) {
    return;
  }
  void verificaUri(doc.uri, cartella, false);
}

async function verificaFileAperto(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    void vscode.window.showInformationMessage(vscode.l10n.t("TCV: no file is open in the editor."));
    return;
  }
  const doc = editor.document;
  if (doc.uri.scheme !== "file") {
    void vscode.window.showInformationMessage(
      vscode.l10n.t("TCV: the file is not saved on disk, there is nothing to analyze."),
    );
    return;
  }
  const cartella = vscode.workspace.getWorkspaceFolder(doc.uri);
  if (!cartella) {
    void vscode.window.showWarningMessage(
      vscode.l10n.t(
        "TCV: the file is not inside an open folder. Open the project's folder: TCV analyzes the files relative to its root.",
      ),
    );
    return;
  }
  if (doc.isDirty) {
    canale.appendLine(
      `[${ora()}] ${vscode.l10n.t("{0} has unsaved changes: TCV analyzes the version on disk.", doc.uri.fsPath)}`,
    );
  }
  await verificaUri(doc.uri, cartella, true);
}

async function verificaUri(uri: vscode.Uri, cartella: vscode.WorkspaceFolder, manuale: boolean): Promise<void> {
  const relativo = percorsoRelativo(cartella.uri.fsPath, uri.fsPath);
  if (relativo === undefined) {
    return;
  }
  if (percorsoImpossibile(relativo)) {
    avvisaErrore(
      vscode.l10n.t("TCV: the file name contains a line break and cannot be passed to tcv: {0}", JSON.stringify(relativo)),
      manuale,
    );
    return;
  }
  const chiave = `file:${chiaveDi(uri.fsPath)}`;
  const r = await scansiona(cartella, { tipo: "file", relativo }, chiave, manuale);
  if (r.stato !== "ok") {
    return;
  }

  const mie: DiagnosticaPura[] = [];
  let altrove = 0;
  for (const [p, lista] of r.conv.perFile) {
    if (chiaveDi(p) === chiaveDi(relativo)) {
      mie.push(...lista);
    } else {
      altrove += lista.length;
    }
  }
  if (altrove > 0) {
    canale.appendLine(
      `  ${vscode.l10n.t("{0} warnings on other files not shown (only {1} was verified)", altrove, relativo)}`,
    );
  }
  collezione.set(uri, mie.map((d) => inDiagnostica(d, cartella)));
  aggiornaBarra();
  const quanti = vscode.l10n.t("{0} warnings on {1}", mie.length, relativo);
  canale.appendLine(`  ${quanti}`);
  if (manuale) {
    vscode.window.setStatusBarMessage(`TCV: ${quanti}`, 5000);
  }
}

async function verificaCambiati(): Promise<void> {
  await verificaCartelle({ tipo: "cambiati" }, "cambiati", (n) =>
    vscode.l10n.t("{0} warnings on the changed files", n),
  );
}

/** La verifica completa: tutto il progetto, con tutti gli strumenti (o tcv.strumenti). Puo' durare minuti. */
async function verificaProgetto(): Promise<void> {
  await verificaCartelle({ tipo: "tutto" }, "tutto", (n) => vscode.l10n.t("{0} warnings in the project", n));
}

async function verificaCartelle(modo: Modo, nome: string, quanti: (n: number) => string): Promise<void> {
  const cartelle = vscode.workspace.workspaceFolders ?? [];
  if (cartelle.length === 0) {
    void vscode.window.showInformationMessage(vscode.l10n.t("TCV: open a project's folder first."));
    return;
  }
  const riuscite: { cartella: vscode.WorkspaceFolder; conv: Conversione }[] = [];
  for (const cartella of cartelle) {
    const r = await scansiona(cartella, modo, `${nome}:${chiaveDi(cartella.uri.fsPath)}`, true);
    if (r.stato === "superata") {
      return; // una richiesta piu' nuova (o "togli gli avvisi") ha preso il suo posto
    }
    if (r.stato === "ok") {
      riuscite.push({ cartella, conv: r.conv });
    }
  }
  if (riuscite.length === cartelle.length) {
    collezione.clear();
  }
  let totale = 0;
  for (const { cartella, conv } of riuscite) {
    togliSottoCartella(cartella);
    for (const lista of conv.perFile.values()) {
      const primo = lista[0];
      if (!primo) {
        continue;
      }
      collezione.set(uriDi(cartella, primo.path), lista.map((d) => inDiagnostica(d, cartella)));
      totale += lista.length;
    }
  }
  aggiornaBarra();
  if (riuscite.length > 0) {
    canale.appendLine(`  ${quanti(totale)}`);
    vscode.window.setStatusBarMessage(`TCV: ${quanti(totale)}`, 5000);
  }
}

function togliAvvisi(): void {
  annullaTutto();
  collezione.clear();
  aggiornaBarra();
}

// ---------------------------------------------------------------- scansione

async function scansiona(
  cartella: vscode.WorkspaceFolder,
  modo: Modo,
  chiave: string,
  manuale: boolean,
): Promise<Risultato> {
  // Una richiesta nuova sulla stessa chiave annulla quella ancora in corso.
  const turno = {};
  turni.set(chiave, turno);
  inCorso.get(chiave)?.annulla();
  inCorso.delete(chiave);
  const attuale = (): boolean => turni.get(chiave) === turno;

  const imp = impostazioni(cartella);
  const trovato = trovaTcv(imp.comando, imp.argomenti, ambienteVero(), discoVero, vscode.l10n.t);
  if (!trovato.ok) {
    avvisaErrore(`TCV: ${trovato.errore}`, manuale, true);
    return { stato: "errore" };
  }
  const tcv = trovato.avvio;
  if (tcv.origine !== origineScritta) {
    origineScritta = tcv.origine;
    canale.appendLine(`[${ora()}] TCV: ${tcv.origine}`);
  }
  // Al salvataggio (non manuale) solo il file e gli strumenti veloci, con le sole regole di Opengrep incluse in TCV
  // (niente download): come l'hook dei commit.
  const salvataggio = !manuale && modo.tipo === "file";

  let tmp: string;
  try {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), "tcv-vscode-"));
  } catch (err) {
    avvisaErrore(vscode.l10n.t("TCV: the temporary folder cannot be created: {0}", messaggioDi(err)), manuale);
    return { stato: "errore" };
  }
  try {
    if (!attuale()) {
      return { stato: "superata" };
    }
    const out = path.join(tmp, "report");
    let modoEffettivo = modo;
    if (modo.tipo === "file" && serveElenco(modo.relativo)) {
      const elenco = path.join(tmp, "files.txt");
      try {
        await fs.writeFile(elenco, `${modo.relativo}\n`, "utf8");
      } catch (err) {
        avvisaErrore(vscode.l10n.t("TCV: the list of files cannot be written: {0}", messaggioDi(err)), manuale);
        return { stato: "errore" };
      }
      modoEffettivo = { tipo: "file", relativo: modo.relativo, elenco };
    }
    const args = argomentiScansione({
      argomenti: tcv.argomenti,
      radice: cartella.uri.fsPath,
      modo: modoEffettivo,
      out,
      strumenti: strumentiPer(salvataggio, imp.strumenti, imp.strumentiAlSalvataggio),
      nonFidato: imp.nonFidato,
    });
    if (!attuale()) {
      return { stato: "superata" };
    }

    canale.appendLine(`[${ora()}] ${mostraComando(tcv.programma, args)}`);
    let processo: Processo;
    try {
      // La cartella di lavoro e' quella provvisoria, mai il progetto (la radice e' gia' un argomento): ne' un
      // tcv.exe del progetto ne' i suoi moduli Python (con python -m tcv) entrano in gioco.
      processo = avvia(tcv.programma, args, tmp, salvataggio ? { ...tcv.env, TCV_REGOLE_INCLUSE: "1" } : tcv.env);
    } catch (err) {
      avvisaErrore(vscode.l10n.t("TCV: \"{0}\" does not start: {1}", tcv.programma, messaggioDi(err)), manuale, true);
      return { stato: "errore" };
    }
    inCorso.set(chiave, processo);
    scansioniAttive++;
    aggiornaBarra();
    const esito = await processo.esito.finally(() => {
      scansioniAttive--;
      if (inCorso.get(chiave) === processo) {
        inCorso.delete(chiave);
      }
      aggiornaBarra();
    });

    if (esito.annullato || !attuale()) {
      canale.appendLine(`  ${vscode.l10n.t("canceled: a newer verification has started")}`);
      return { stato: "superata" };
    }
    const stderr = esito.stderr.trim();
    if (stderr) {
      canale.appendLine(rientra(stderr));
    }
    if (esito.erroreAvvio) {
      const e = esito.erroreAvvio;
      const msg =
        e.code === "ENOENT"
          ? vscode.l10n.t(
              "TCV: the program \"{0}\" was not found. Put in tcv.comando the path of TCV's tcv.cmd, or the python where it is installed and [\"-m\", \"tcv\"] in tcv.argomenti.",
              tcv.programma,
            )
          : vscode.l10n.t("TCV: \"{0}\" does not start ({1}).", tcv.programma, e.code ?? e.message);
      avvisaErrore(msg, manuale, true);
      return { stato: "errore" };
    }
    const uscita =
      esito.codice === null
        ? vscode.l10n.t("no exit code (process closed)")
        : vscode.l10n.t("exit code {0}", esito.codice);
    canale.appendLine(`  ${uscita}`);
    if (esito.codice === 2) {
      avvisaErrore(vscode.l10n.t("TCV: usage error. {0}", rigaDErrore(stderr) || dettagliNelCanale()), manuale);
      return { stato: "errore" };
    }

    let testo: string;
    try {
      testo = await fs.readFile(path.join(out, "report.json"), "utf8");
    } catch {
      avvisaErrore(
        vscode.l10n.t(
          "TCV did not write the report (code {0}). {1}",
          esito.codice ?? "?",
          rigaDErrore(stderr) || dettagliNelCanale(),
        ),
        manuale,
      );
      return { stato: "errore" };
    }
    let conv: Conversione;
    try {
      conv = convertiReport(JSON.parse(testo) as unknown, vscode.l10n.t, imp.gravitaMinima);
    } catch (err) {
      avvisaErrore(vscode.l10n.t("TCV: report.json cannot be read: {0}", messaggioDi(err)), manuale);
      return { stato: "errore" };
    }
    if (!attuale()) {
      return { stato: "superata" };
    }
    riassumi(conv, esito.codice, manuale);
    return { stato: "ok", conv };
  } finally {
    await fs.rm(tmp, { recursive: true, force: true }).catch(() => undefined);
  }
}

/** Scrive nel canale cio' che il report dice oltre agli avvisi. */
function riassumi(conv: Conversione, codice: number | null, manuale: boolean): void {
  if (codice === 1) {
    canale.appendLine(`  ${vscode.l10n.t("severity threshold exceeded (the report is there anyway)")}`);
  }
  for (const s of conv.strumentiFalliti) {
    canale.appendLine(`  ${vscode.l10n.t("tool failed: {0}", s.detail ? `${s.name} — ${s.detail}` : s.name)}`);
  }
  for (const w of conv.avvertimenti) {
    canale.appendLine(`  ${vscode.l10n.t("warning: {0}", w)}`);
  }
  for (const a of conv.senzaFile) {
    const avviso = vscode.l10n.t(
      "warning without a file (it cannot be shown in the editor): [{0}] {1}: {2}",
      a.gravita,
      a.code,
      a.message,
    );
    canale.appendLine(`  ${avviso}`);
  }
  if (codice === 3 || conv.strumentiFalliti.length > 0) {
    const nomi = conv.strumentiFalliti.map((s) => s.name).join(", ");
    avvisaAttenzione(
      vscode.l10n.t(
        "TCV: one or more tools could not run{0}: the warnings shown may be incomplete.",
        nomi ? ` (${nomi})` : "",
      ),
      manuale,
    );
  }
}

// ---------------------------------------------------------------- diagnostiche

function inDiagnostica(d: DiagnosticaPura, cartella: vscode.WorkspaceFolder): vscode.Diagnostic {
  const uri = uriDi(cartella, d.path);
  const diag = new vscode.Diagnostic(intervalloRiga(uri, d.line), d.message, LIVELLI[d.livello]);
  diag.source = d.source;
  diag.code = d.code;
  if (d.related.length > 0) {
    diag.relatedInformation = d.related.map((r) => {
      const u = uriDi(cartella, r.path);
      return new vscode.DiagnosticRelatedInformation(new vscode.Location(u, intervalloRiga(u, r.line)), r.message);
    });
  }
  return diag;
}

/** La riga intera; se il file e' aperto, dal primo carattere non vuoto alla fine. */
function intervalloRiga(uri: vscode.Uri, riga: number): vscode.Range {
  const doc = vscode.workspace.textDocuments.find((t) => t.uri.toString() === uri.toString());
  if (doc && doc.lineCount > 0) {
    const r = Math.min(riga, doc.lineCount - 1);
    const linea = doc.lineAt(r);
    const inizio = linea.isEmptyOrWhitespace ? 0 : linea.firstNonWhitespaceCharacterIndex;
    return new vscode.Range(r, inizio, r, linea.range.end.character);
  }
  return new vscode.Range(riga, 0, riga, Number.MAX_SAFE_INTEGER);
}

function uriDi(cartella: vscode.WorkspaceFolder, relativo: string): vscode.Uri {
  if (path.isAbsolute(relativo) || /^[A-Za-z]:\//.test(relativo)) {
    return vscode.Uri.file(relativo);
  }
  return vscode.Uri.joinPath(cartella.uri, ...relativo.split("/"));
}

/** Toglie le diagnostiche dei file dentro `cartella`. */
function togliSottoCartella(cartella: vscode.WorkspaceFolder): void {
  const daTogliere: vscode.Uri[] = [];
  collezione.forEach((uri) => {
    if (vscode.workspace.getWorkspaceFolder(uri)?.uri.toString() === cartella.uri.toString()) {
      daTogliere.push(uri);
    }
  });
  for (const uri of daTogliere) {
    collezione.delete(uri);
  }
}

// ---------------------------------------------------------------- interfaccia

function aggiornaBarra(): void {
  if (!barra) {
    return;
  }
  if (!impostazioni(undefined).barraDiStato) {
    barra.hide();
    return;
  }
  let n = 0;
  collezione.forEach((_uri, diags) => {
    n += diags.length;
  });
  if (scansioniAttive > 0) {
    barra.text = `$(sync~spin) TCV ${n}`;
    barra.tooltip = vscode.l10n.t("{0}: verification in progress; {1} warnings so far. Click: Problems panel.", NOME, n);
  } else {
    barra.text = `$(shield) TCV ${n}`;
    barra.tooltip = vscode.l10n.t("{0}: {1} warnings. Click: Problems panel.", NOME, n);
  }
  barra.show();
}

/**
 * Errore in un riquadro. Durante i salvataggi lo stesso messaggio compare una volta sola
 * (finche' non cambiano le impostazioni), per non riproporlo a ogni Ctrl+S.
 */
function avvisaErrore(messaggio: string, manuale: boolean, conImpostazioni = false): void {
  canale.appendLine(`  ${messaggio}`);
  if (!manuale && erroriMostrati.has(messaggio)) {
    return;
  }
  erroriMostrati.add(messaggio);
  const canaleAzione = vscode.l10n.t("Show the channel");
  const azioni = conImpostazioni ? [vscode.l10n.t("Open the settings"), canaleAzione] : [canaleAzione];
  void vscode.window.showErrorMessage(messaggio, ...azioni).then(gestisciAzione);
}

function avvisaAttenzione(messaggio: string, manuale: boolean): void {
  if (!manuale && erroriMostrati.has(messaggio)) {
    return;
  }
  erroriMostrati.add(messaggio);
  void vscode.window.showWarningMessage(messaggio, vscode.l10n.t("Show the channel")).then(gestisciAzione);
}

function gestisciAzione(scelta: string | undefined): void {
  if (scelta === vscode.l10n.t("Show the channel")) {
    canale.show(true);
  } else if (scelta === vscode.l10n.t("Open the settings")) {
    void vscode.commands.executeCommand("workbench.action.openSettings", "@ext:z0cc0.the-code-verifier");
  }
}

function annullaTutto(): void {
  turni.clear();
  for (const p of inCorso.values()) {
    p.annulla();
  }
  inCorso.clear();
}

// ---------------------------------------------------------------- piccoli aiuti

/** Chiave per confrontare percorsi: su Windows maiuscole e minuscole sono lo stesso file. */
function chiaveDi(p: string): string {
  const n = p.replace(/\\/g, "/");
  return SU_WINDOWS ? n.toLowerCase() : n;
}

function ora(): string {
  return new Date().toLocaleTimeString("it-IT");
}

/** La riga di stderr che dice l'errore: "errore: ..." di tcv ("error: ..." se parla inglese), altrimenti l'ultima (in un traceback, l'eccezione). */
function rigaDErrore(testo: string): string {
  const righe = testo.split(/\r?\n/).map((r) => r.trim()).filter((r) => r !== "");
  return righe.find((r) => /^errore?:/.test(r)) ?? righe[righe.length - 1] ?? "";
}

function dettagliNelCanale(): string {
  return vscode.l10n.t("The details are in the output channel THE CODE VERIFIER.");
}

function messaggioDi(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function rientra(testo: string): string {
  return testo
    .split(/\r?\n/)
    .map((r) => `  | ${r}`)
    .join("\n");
}
