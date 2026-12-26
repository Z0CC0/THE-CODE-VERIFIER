// LA FINESTRA VEDE CIO' CHE CAMBIA DAL TERMINALE (THE COMMAND, 2.13 e 2.14): una volta al secondo l'impronta dei
// file di stato che le viste mostrano (misura e ora di modifica di ognuno); se cambia, la vista aperta si
// rilegge con i comandi di tcv. Qui non si legge il contenuto di nessun file: solo le loro misure.
//
// LA BASE e' l'impronta che corrisponde a cio' che la finestra mostra. Una rilettura completa la prende PRIMA dei
// suoi comandi (cosi' un file cambiato mentre legge resta diverso dalla base e il giro dopo rilegge di nuovo); un
// comando della finestra che scrive aggiorna la base solo dei file che erano come la base prima di lui (`adotta`):
// le sue scritture non si rileggono, una modifica dal terminale arrivata prima o durante si'.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// I file di stato di TCV in una cartella dei dati (AGENTS.md di TCV, «Dove sta lo stato»).
pub const FILE_DI_STATO: [&str; 5] = ["tcv-report/report.json", ".tcv-reviews.json", ".tcv-history.jsonl", ".tcv.toml", "events.jsonl"];

/// La cartella dei progetti seguiti, con la regola di `src/tcv/luoghi.py`: TCV_PROGETTI_DIR, poi
/// TCV_HOME/progetti, poi la cartella di THE CODE VERIFIER (su Windows `%USERPROFILE%\.the-code-verifier`, fuori
/// da AppData: dentro un'app impacchettata AppData e' una copia privata; i dati della cartella vecchia li sposta
/// tcv al primo comando).
pub fn cartella_progetti() -> PathBuf {
    cartella_progetti_da(|n| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from))
}

fn cartella_progetti_da(var: impl Fn(&str) -> Option<PathBuf>) -> PathBuf {
    if let Some(p) = var("TCV_PROGETTI_DIR") {
        return p;
    }
    if let Some(h) = var("TCV_HOME") {
        return h.join("progetti");
    }
    let casa = var("USERPROFILE").or_else(|| var("HOME")).unwrap_or_default();
    let base = if cfg!(windows) {
        casa.join(".the-code-verifier")
    } else if cfg!(target_os = "macos") {
        casa.join("Library").join("Application Support").join("THE-CODE-VERIFIER")
    } else {
        var("XDG_DATA_HOME").unwrap_or_else(|| casa.join(".local").join("share")).join("the-code-verifier")
    };
    base.join("progetti")
}

/// Misura e ora di modifica di un file (None se non c'e').
pub type Impronta = Option<(u64, u128)>;

/// L'impronta di ogni file.
pub type Impronte = HashMap<PathBuf, Impronta>;

fn impronta(f: &Path) -> Impronta {
    let m = std::fs::metadata(f).ok()?;
    let t = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
    Some((m.len(), t))
}

/// Le impronte di questi file (sul filo di chi chiama: un disco di rete puo' rispondere piano).
pub fn impronte(file: &[PathBuf]) -> Impronte {
    file.iter().map(|f| (f.clone(), impronta(f))).collect()
}

/// Il giro di guardia: true se un file che la base conosce e' cambiato (allora si rilegge, e la base nuova la da'
/// la rilettura). I file nuovi nell'elenco (un progetto appena aggiunto, un altro progetto scelto) entrano nella
/// base cosi' come sono.
pub fn cambiati(base: &mut Impronte, ora: &Impronte) -> bool {
    if ora.iter().any(|(f, i)| base.get(f).is_some_and(|b| b != i)) {
        return true;
    }
    for (f, i) in ora {
        base.entry(f.clone()).or_insert(*i);
    }
    false
}

/// Dopo un comando della finestra che scrive: i file che prima del comando erano come la base prendono l'impronta
/// di dopo (le scritture del comando non sono una novita' da rileggere); gli altri restano, e il giro di guardia
/// li vede cambiati.
pub fn adotta(base: &mut Impronte, prima: &Impronte, dopo: &Impronte) {
    for (f, d) in dopo {
        if prima.get(f).is_some_and(|p| base.get(f) == Some(p)) {
            base.insert(f.clone(), *d);
        }
    }
}

/// I file di stato di una cartella dei dati.
pub fn di(cartella: &Path) -> Vec<PathBuf> {
    FILE_DI_STATO.iter().map(|f| cartella.join(f)).collect()
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn la_firma_cambia_quando_cambia_un_file() {
        let cartella = std::env::temp_dir().join(format!("tcv-finestra-firma-{}", std::process::id()));
        std::fs::create_dir_all(&cartella).unwrap();
        let file = di(&cartella);
        let prima = impronte(&file);
        assert_eq!(prima, impronte(&file));
        std::fs::write(cartella.join(".tcv-reviews.json"), "{}").unwrap();
        assert_ne!(prima, impronte(&file));
        std::fs::remove_dir_all(&cartella).unwrap();
    }

    /// Punto 3 (1.1.7): un file cambiato mentre la finestra rilegge si vede al giro dopo. Prima la firma si
    /// azzerava a fine comando e il giro dopo la prendeva come punto di partenza: la modifica restava invisibile.
    #[test]
    fn una_modifica_durante_la_rilettura_si_rilegge() {
        let cartella = std::env::temp_dir().join(format!("tcv-finestra-base-{}", std::process::id()));
        std::fs::create_dir_all(&cartella).unwrap();
        let file = di(&cartella);
        let verdetti = cartella.join(".tcv-reviews.json");
        std::fs::write(&verdetti, "{}").unwrap();
        // la rilettura prende l'impronta prima dei suoi comandi...
        let prima = impronte(&file);
        // ...e mentre legge un verdetto cambia dal terminale
        std::fs::write(&verdetti, "{\"un\": \"verdetto\"}").unwrap();
        let mut base = prima;
        assert!(cambiati(&mut base, &impronte(&file)), "la modifica fatta durante la lettura deve far rileggere");
        // la rilettura dopo prende la base nuova: niente da rileggere finche' non cambia altro
        let mut base = impronte(&file);
        assert!(!cambiati(&mut base, &impronte(&file)));
        std::fs::remove_dir_all(&cartella).unwrap();
    }

    /// Le scritture di un comando della finestra non fanno rileggere; una modifica dal terminale arrivata prima si'.
    #[test]
    fn le_scritture_della_finestra_non_si_rileggono_quelle_del_terminale_si() {
        let a = PathBuf::from("a");
        let b = PathBuf::from("b");
        let imp = |x: Impronta, y: Impronta| -> Impronte { [(a.clone(), x), (b.clone(), y)].into_iter().collect() };
        let mut base = imp(Some((1, 1)), Some((1, 1)));
        // prima del comando b era gia' cambiato dal terminale; il comando scrive a
        let prima = imp(Some((1, 1)), Some((2, 2)));
        let dopo = imp(Some((3, 3)), Some((2, 2)));
        adotta(&mut base, &prima, &dopo);
        assert_eq!(base.get(&a), Some(&Some((3, 3))));
        assert!(cambiati(&mut base, &dopo), "b, cambiato dal terminale, si deve rileggere");
        // un file nuovo nell'elenco entra nella base senza far rileggere
        let mut base = imp(Some((3, 3)), Some((2, 2)));
        let mut ora = base.clone();
        ora.insert(PathBuf::from("c"), None);
        assert!(!cambiati(&mut base, &ora));
        assert!(base.contains_key(&PathBuf::from("c")));
    }

    #[test]
    fn la_cartella_dei_progetti_segue_la_regola_di_tcv() {
        let casa = PathBuf::from("casa-finta");
        let solo = |nomi: &'static [(&'static str, &'static str)]| {
            move |n: &str| nomi.iter().find(|(k, _)| *k == n).map(|(_, v)| PathBuf::from(v))
        };
        let attesa = if cfg!(windows) {
            casa.join(".the-code-verifier").join("progetti")
        } else if cfg!(target_os = "macos") {
            casa.join("Library").join("Application Support").join("THE-CODE-VERIFIER").join("progetti")
        } else {
            casa.join(".local").join("share").join("the-code-verifier").join("progetti")
        };
        // LOCALAPPDATA non conta piu': i dati stanno nel profilo, fuori da AppData
        let senza = solo(&[("USERPROFILE", "casa-finta"), ("HOME", "casa-finta"), ("LOCALAPPDATA", "appdata-finta")]);
        assert_eq!(cartella_progetti_da(senza), attesa);
        let home = solo(&[("USERPROFILE", "casa-finta"), ("TCV_HOME", "dati-tcv")]);
        assert_eq!(cartella_progetti_da(home), PathBuf::from("dati-tcv").join("progetti"));
        let precisa = solo(&[("TCV_HOME", "dati-tcv"), ("TCV_PROGETTI_DIR", "progetti-tcv")]);
        assert_eq!(cartella_progetti_da(precisa), PathBuf::from("progetti-tcv"));
    }
}
