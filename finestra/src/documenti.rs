// I REPORT DA APRIRE con un clic: il PDF, il testo (TXT), la pagina HTML e la cartella di un progetto, e il
// riepilogo di tutti i progetti. Dove stanno lo dice tcv (`report.read`); se il PDF o il TXT mancano (una
// verifica fatta con una versione vecchia) li scrive tcv (`report.write`), se manca il riepilogo lo scrive
// `projects.dashboard`, e solo dopo si aprono. Aprire un file e' per una persona davanti allo schermo, non
// e' un comando: lo fa il sistema (explorer su Windows, open sul Mac, xdg-open su Linux).
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use slint::ComponentHandle;

use crate::bottoni::comando;
use crate::lingua::it_en;
use crate::viste::{cartella_progetti, con, in_fondo, messaggio, rileggi, testo_di};
use crate::{guarda, tcv, Principale, Stato};

/// Fa aprire un file o una cartella al programma che il sistema usa per quel tipo.
fn apri_file(percorso: &Path) -> Result<(), String> {
    let apri = if cfg!(windows) { "explorer" } else if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    std::process::Command::new(apri).arg(percorso).spawn().map(|_| ())
        .map_err(|e| format!("{}{e}", it_en("non riesco ad aprire il file: ", "cannot open the file: ")))
}

/// Il percorso di un documento nei dati di `report.read`/`report.write`, se il file c'e'.
fn c_e(dati: &Value, chiave: &str) -> Option<PathBuf> {
    let p = PathBuf::from(testo_di(dati, chiave));
    (!p.as_os_str().is_empty() && p.exists()).then_some(p)
}

/// Apre un report di un progetto: `formato` pdf, txt, html o cartella.
pub fn apri_documento(ui: &Principale, id: &str, formato: &str) {
    if id.is_empty() {
        return;
    }
    let id = id.to_string();
    let formato = formato.to_string();
    in_fondo(ui, move || -> Result<(PathBuf, Option<String>), String> {
        let dove = cartella_progetti();   // guarda il disco: qui, non sul filo della finestra
        let letto = tcv::leggi(&[(comando("leggi_report"), json!({"project": id}))], Some(&dove))?;
        let dati = letto.into_iter().next().and_then(|x| x.get("data").cloned()).unwrap_or(Value::Null);
        let chiave = if formato == "cartella" { "folder" } else { formato.as_str() };
        if let Some(p) = c_e(&dati, chiave) {
            return Ok((p, None));
        }
        if c_e(&dati, "json").is_none() {
            return Err(format!("{}: {}", testo_di(&dati, "project"),
                it_en("non c'è ancora un report, prima va verificato (VERIFICA)", "there is no report yet, check it first (VERIFY)")));
        }
        if formato != "pdf" && formato != "txt" {
            return Err(format!("{}: {}", testo_di(&dati, "project"), it_en("questo file del report non c'è", "this report file is missing")));
        }
        // una verifica di una versione vecchia: il PDF e il TXT si scrivono adesso dal report.json
        let scritto = tcv::esegui(comando("scrivi_report"), json!({"project": id, "formats": "txt,pdf"}), Some(&dove))?;
        let dati = scritto.get("data").cloned().unwrap_or(Value::Null);
        let p = c_e(&dati, &formato).ok_or_else(|| testo_di(&scritto, "text"))?;
        Ok((p, Some(testo_di(&scritto, "text"))))
    }, |ui, esito| {
        match esito {
            Ok((p, scritto)) => {
                if let Err(e) = apri_file(&p) {
                    messaggio(ui, &e, true);
                } else if let Some(t) = scritto {
                    messaggio(ui, &t, false);
                    rileggi(ui);   // ora il progetto ha il PDF e il TXT: i menu dicono «apri»
                }
            }
            Err(e) => messaggio(ui, &e, true),
        }
    });
}

/// Dove sta il riepilogo di tutti i progetti: quello detto dall'ultima verifica in questa finestra, se no
/// accanto al cruscotto (`riepilogo.pdf` e `riepilogo.txt`, i nomi di `esporta.RIEPILOGO` di tcv).
pub fn riepilogo(formato: &str) -> PathBuf {
    con(|i| i.riepilogo.as_ref().map(|r| PathBuf::from(testo_di(r, &format!("summary_{formato}")))))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| guarda::cartella_progetti().join(format!("riepilogo.{formato}")))
}

/// Apre il riepilogo di tutti i progetti: pdf, txt o cartella. Se manca, prima `projects.dashboard`.
pub fn apri_riepilogo(ui: &Principale, formato: &str) {
    let formato = formato.to_string();
    let percorso = if formato == "cartella" { guarda::cartella_progetti() } else { riepilogo(&formato) };
    in_fondo(ui, move || -> Result<(PathBuf, Option<Value>), String> {
        let dove = cartella_progetti();
        if percorso.exists() {
            return Ok((percorso, None));
        }
        let fatto = tcv::esegui(comando("crea_riepilogo"), json!({}), Some(&dove))?;
        let dati = fatto.get("data").cloned().unwrap_or(Value::Null);
        let p = PathBuf::from(testo_di(&dati, &format!("summary_{formato}")));
        if p.exists() { Ok((p, Some(dati))) } else { Err(testo_di(&fatto, "text")) }
    }, |ui, esito| {
        match esito {
            Ok((p, scritto)) => {
                if let Some(dati) = scritto {
                    con(|i| i.riepilogo = Some(dati));
                    ui.global::<Stato>().set_riepilogo_pdf(true);
                    messaggio(ui, it_en("scritto il riepilogo di tutti i progetti", "wrote the summary of all projects"), false);
                }
                if let Err(e) = apri_file(&p) {
                    messaggio(ui, &e, true);
                }
            }
            Err(e) => messaggio(ui, &e, true),
        }
    });
}
