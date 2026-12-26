// LA FINESTRA VEDE CIO' CHE CAMBIA DAL TERMINALE (THE COMMAND, 2.14): una volta al secondo la firma dei
// file di stato che le viste mostrano (nome, misura, ora di modifica); se cambia, la vista aperta si
// rilegge con i comandi di tcv. Qui non si legge il contenuto di nessun file: solo le loro misure.
use std::hash::{Hash, Hasher};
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

/// La firma di questi file (quelli che mancano contano come mancanti).
pub fn firma(file: &[PathBuf]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for f in file {
        f.hash(&mut h);
        if let Ok(m) = std::fs::metadata(f) {
            m.len().hash(&mut h);
            if let Ok(t) = m.modified() {
                t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0).hash(&mut h);
            }
        } else {
            u8::MAX.hash(&mut h);
        }
    }
    h.finish()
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
        let prima = firma(&file);
        assert_eq!(prima, firma(&file));
        std::fs::write(cartella.join(".tcv-reviews.json"), "{}").unwrap();
        assert_ne!(prima, firma(&file));
        std::fs::remove_dir_all(&cartella).unwrap();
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
