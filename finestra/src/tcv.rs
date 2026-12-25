// TCV DA QUI: la finestra non ha logica sua. Ogni dato e ogni azione sono un comando del registro di
// THE CODE VERIFIER (THE COMMAND), lanciato come lo lancerebbe una persona dal terminale:
//   - un'azione:   tcv exec <comando> --params '<json>' --json [--data <cartella>]
//   - le letture:  tcv run - --json [--data <cartella>]   (le righe dello script su stdin: una lettura
//                  dentro `run` non viene tagliata, e il testo resta intero)
//   - la versione: tcv status --json
// Si legge il JSON che stampa. Un rifiuto arriva su stderr come {"ok":false,"error":...}: la finestra
// lo mostra cosi' com'e'.
//
// QUALE TCV. In quest'ordine:
//   1. `--python <python.exe> --percorso <cartella>` sulla riga di comando (li scrive il collegamento
//      del menu Start fatto da `tcv finestra --menu-start`);
//   2. TCV_FINESTRA_PYTHON e TCV_FINESTRA_PERCORSO nell'ambiente (li mette `tcv finestra`);
//   3. il repository che contiene l'eseguibile (`finestra/target/release/` sta due cartelle sotto la
//      radice): il Python di `.venv`, o TCV_PYTHON, o `python`, con `src` nel PYTHONPATH, come `tcv.cmd`;
//   4. `tcv` nel PATH.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde_json::{json, Value};

/// Come si lancia tcv: il programma, gli argomenti che vengono prima del verbo, la cartella da mettere
/// in testa al PYTHONPATH.
#[derive(Clone, Debug)]
pub struct Tcv {
    pub programma: PathBuf,
    pub prima: Vec<String>,
    pub pythonpath: Option<PathBuf>,
}

static TCV: OnceLock<Tcv> = OnceLock::new();

/// Nessuna finestra di console per i processi lanciati da qui (Windows).
#[cfg(windows)]
const SENZA_CONSOLE: u32 = 0x0800_0000;

fn con_python(python: PathBuf, percorso: Option<PathBuf>) -> Tcv {
    Tcv { programma: python, prima: vec!["-m".into(), "tcv.cli".into()], pythonpath: percorso }
}

/// Trova tcv (vedi in cima). `argomenti` e' la riga di comando della finestra.
pub fn trova(argomenti: &[String]) -> Tcv {
    let dopo = |nome: &str| argomenti.iter().position(|a| a == nome).and_then(|i| argomenti.get(i + 1)).cloned();
    if let Some(python) = dopo("--python") {
        return con_python(python.into(), dopo("--percorso").map(PathBuf::from));
    }
    let da_ambiente = |nome: &str| std::env::var(nome).ok().filter(|v| !v.is_empty());
    if let Some(python) = da_ambiente("TCV_FINESTRA_PYTHON") {
        return con_python(python.into(), da_ambiente("TCV_FINESTRA_PERCORSO").map(PathBuf::from));
    }
    if let Some(radice) = std::env::current_exe().ok().and_then(|e| {
        e.ancestors().skip(1).find(|c| c.join("src").join("tcv").join("cli.py").is_file()).map(Path::to_path_buf)
    }) {
        let venv = radice.join(".venv").join(if cfg!(windows) { "Scripts" } else { "bin" })
            .join(if cfg!(windows) { "python.exe" } else { "python" });
        let python = if venv.is_file() {
            venv
        } else if let Some(p) = da_ambiente("TCV_PYTHON") {
            PathBuf::from(p)
        } else {
            PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
        };
        return con_python(python, Some(radice.join("src")));
    }
    Tcv { programma: PathBuf::from("tcv"), prima: vec![], pythonpath: None }
}

pub fn imposta(t: Tcv) {
    let _ = TCV.set(t);
}

fn tcv() -> &'static Tcv {
    TCV.get_or_init(|| trova(&[]))
}

/// Cosa direbbe una persona per lanciare lo stesso tcv (per i messaggi).
pub fn descrizione() -> String {
    let t = tcv();
    let mut s = t.programma.display().to_string();
    for a in &t.prima {
        s.push(' ');
        s.push_str(a);
    }
    s
}

/// Lancia tcv con questi argomenti (e, se c'e', questo ingresso su stdin). Restituisce lo stdout se
/// tcv esce con 0, altrimenti il suo messaggio d'errore.
fn lancia(argomenti: &[String], ingresso: Option<String>) -> Result<String, String> {
    let t = tcv();
    let mut c = Command::new(&t.programma);
    c.args(&t.prima).args(argomenti);
    c.env("PYTHONUTF8", "1").env("TCV_TERMINALE", "1");
    if let Some(p) = &t.pythonpath {
        let mut cartelle = vec![p.clone()];
        if let Some(prima) = std::env::var_os("PYTHONPATH") {
            cartelle.extend(std::env::split_paths(&prima));
        }
        if let Ok(unito) = std::env::join_paths(cartelle) {
            c.env("PYTHONPATH", unito);
        }
    }
    c.stdin(if ingresso.is_some() { Stdio::piped() } else { Stdio::null() });
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(SENZA_CONSOLE);
    }
    let mut figlio = c.spawn().map_err(|e| format!("{} ({}): {e}", crate::lingua::it_en("non riesco a lanciare tcv", "cannot start tcv"), descrizione()))?;
    if let Some(testo) = ingresso {
        if let Some(mut stdin) = figlio.stdin.take() {
            // scritto da un filo a parte: con uno script lungo stdin e stdout si riempirebbero a vicenda
            std::thread::spawn(move || {
                let _ = stdin.write_all(testo.as_bytes());
            });
        }
    }
    let uscita = figlio.wait_with_output().map_err(|e| format!("tcv: {e}"))?;
    let stdout = String::from_utf8_lossy(&uscita.stdout).into_owned();
    if uscita.status.success() {
        return Ok(stdout);
    }
    Err(errore(&String::from_utf8_lossy(&uscita.stderr), uscita.status.code()))
}

/// Il messaggio d'errore di tcv: la riga {"ok":false,"error":...} di `--json` (senza il «line 1: » degli
/// script di una riga sola), oppure l'ultima riga di un guasto.
pub fn errore(stderr: &str, codice: Option<i32>) -> String {
    for riga in stderr.lines() {
        let riga = riga.trim();
        if !riga.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(riga) {
            if v.get("ok") == Some(&Value::Bool(false)) {
                let testo = v.get("error").and_then(Value::as_str).unwrap_or(crate::lingua::it_en("errore", "error")).to_string();
                return testo.strip_prefix("line 1: ").map(str::to_string).unwrap_or(testo);
            }
        }
    }
    let ultima = stderr.lines().rev().map(str::trim).find(|r| !r.is_empty() && !r.starts_with("skipped, written by"));
    match ultima {
        Some(r) if stderr.contains("Traceback") => format!("{}{r}", crate::lingua::it_en("guasto di tcv: ", "tcv crashed: ")),
        Some(r) => r.to_string(),
        None => format!("{} {}", crate::lingua::it_en("tcv e' uscito con il codice", "tcv exited with code"), codice.map(|c| c.to_string()).unwrap_or("?".into())),
    }
}

fn con_dati(mut argomenti: Vec<String>, dati: Option<&Path>) -> Vec<String> {
    if let Some(d) = dati {
        argomenti.push("--data".into());
        argomenti.push(d.display().to_string());
    }
    argomenti
}

/// Un'azione: `tcv exec <comando> --params <json> --json`. Restituisce l'oggetto {"id","ok","ids","data","text"}.
pub fn esegui(comando: &str, parametri: Value, dati: Option<&Path>) -> Result<Value, String> {
    let mut argomenti = vec!["exec".to_string(), comando.to_string(), "--json".into()];
    if parametri.as_object().is_some_and(|o| !o.is_empty()) {
        argomenti.push("--params".into());
        argomenti.push(parametri.to_string());
    }
    let uscita = lancia(&con_dati(argomenti, dati), None)?;
    serde_json::from_str(uscita.trim()).map_err(|e| format!("{}{e}", crate::lingua::it_en("tcv ha risposto qualcosa che non e' JSON: ", "tcv answered something that is not JSON: ")))
}

/// Una o piu' letture nello stesso processo: `tcv run - --json`. Restituisce un oggetto
/// {"id","ok","ids","data","text"} per riga, nello stesso ordine.
pub fn leggi(righe: &[(&str, Value)], dati: Option<&Path>) -> Result<Vec<Value>, String> {
    let mut script = String::new();
    for (comando, parametri) in righe {
        script.push_str(&json!({"id": comando, "params": parametri}).to_string());
        script.push('\n');
    }
    let uscita = lancia(&con_dati(vec!["run".into(), "-".into(), "--json".into()], dati), Some(script))?;
    match serde_json::from_str::<Value>(uscita.trim()) {
        Ok(Value::Array(v)) => Ok(v),
        Ok(_) => Err(crate::lingua::it_en("tcv run non ha risposto con una lista", "tcv run did not answer with a list").into()),
        Err(e) => Err(format!("{}{e}", crate::lingua::it_en("tcv ha risposto qualcosa che non e' JSON: ", "tcv answered something that is not JSON: "))),
    }
}

/// `tcv status --json` su una cartella qualsiasi: serve la versione.
pub fn stato(dati: &Path) -> Result<Value, String> {
    let uscita = lancia(&con_dati(vec!["status".into(), "--json".into()], Some(dati)), None)?;
    serde_json::from_str(uscita.trim()).map_err(|e| format!("{}{e}", crate::lingua::it_en("tcv ha risposto qualcosa che non e' JSON: ", "tcv answered something that is not JSON: ")))
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn l_errore_di_un_rifiuto_e_il_messaggio_di_tcv() {
        let e = errore("{\"ok\":false,\"error\":\"line 1: verdetti.aggiungi: motivo: given \\\"\\\", accepted: un motivo non vuoto\",\"line\":1,\"param\":\"motivo\"}\n", Some(1));
        assert_eq!(e, "verdetti.aggiungi: motivo: given \"\", accepted: un motivo non vuoto");
    }

    #[test]
    fn un_guasto_da_l_ultima_riga() {
        let e = errore("Traceback (most recent call last):\n  File \"x\"\nValueError: rotto\n", Some(1));
        assert_eq!(e, "guasto di tcv: ValueError: rotto");
    }

    #[test]
    fn senza_niente_dice_il_codice() {
        assert_eq!(errore("", Some(3)), "tcv e' uscito con il codice 3");
    }
}
