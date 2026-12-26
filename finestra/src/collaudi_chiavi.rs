// LE CHIAVI CHE LA FINESTRA LEGGE: ogni nome di chiave scritto nel Rust della finestra per leggere una risposta di tcv
// (`testo_di(p, "name")`, `numero(d, "count")`, `x.get("data")`, `contains_key("scope")`...) deve stare in
// `chiavi.json`, l'elenco delle chiavi di ogni comando. Il collaudo Python `tests/test_finestra_chiavi.py` controlla
// poi che ognuna di quelle chiavi ci sia davvero nelle risposte dei comandi: insieme prendono una chiave rinominata
// in tcv e rimasta vecchia nella finestra (`cambio_sicurezza` -> `security_change`, sfuggita nella 1.1.6).
use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

/// Le funzioni della finestra che leggono una chiave: il nome della chiave e' la prima stringa dopo una virgola.
const LETTORI: [&str; 6] = ["testo_di", "testo", "numero", "conto", "il_piu", "c_e"];

/// Le chiavi di `chiavi.json`: ogni pezzo di ogni percorso, di ogni comando, e quelle della busta.
fn chiavi_note() -> BTreeSet<String> {
    let testo = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("chiavi.json")).unwrap();
    let elenco: Value = serde_json::from_str(&testo).unwrap();
    let mut note = BTreeSet::new();
    for (comando, percorsi) in elenco.as_object().unwrap() {
        if comando.starts_with('_') {
            continue;
        }
        for p in percorsi.as_array().unwrap_or_else(|| panic!("{comando}: non e' una lista")) {
            for pezzo in p.as_str().unwrap().split('.') {
                let pezzo = pezzo.trim_end_matches("[]");
                if !pezzo.is_empty() {
                    note.insert(pezzo.to_string());
                }
            }
        }
    }
    note
}

/// La stringa che comincia a `da` (subito dopo le virgolette): il testo fino alle virgolette di chiusura.
fn stringa(testo: &str, da: usize) -> Option<&str> {
    let resto = &testo[da..];
    resto.find('"').map(|fine| &resto[..fine])
}

fn e_una_chiave(t: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && t.starts_with(|c: char| c.is_ascii_lowercase())
}

/// Le chiavi lette in un pezzo di Rust, con la riga.
fn chiavi_lette(codice: &str) -> Vec<(usize, String)> {
    let mut trovate = vec![];
    let riga_di = |i: usize| codice[..i].matches('\n').count() + 1;
    // x.get("chiave"), contains_key("chiave"), si("chiave")
    for segno in [".get(\"", "contains_key(\"", " si(\"", "(si(\""] {
        let mut da = 0;
        while let Some(i) = codice[da..].find(segno) {
            let inizio = da + i + segno.len();
            if let Some(k) = stringa(codice, inizio).filter(|k| e_una_chiave(k)) {
                trovate.push((riga_di(inizio), k.to_string()));
            }
            da = inizio;
        }
    }
    // lettore(espressione, "chiave"...): la prima stringa dopo una virgola, dentro la chiamata
    for nome in LETTORI {
        let segno = format!("{nome}(");
        let mut da = 0;
        while let Some(i) = codice[da..].find(&segno) {
            let inizio = da + i;
            da = inizio + segno.len();
            let prima = codice[..inizio].chars().next_back();
            if prima.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':') || codice[..inizio].ends_with("fn ") {
                continue;   // un'altra funzione (testo_di dentro altri nomi, la definizione)
            }
            let mut profondo = 1;
            let mut dopo_virgola = false;
            let mut j = da;
            let byte = codice.as_bytes();
            while j < byte.len() && profondo > 0 {
                match byte[j] {
                    b'(' | b'[' | b'{' => profondo += 1,
                    b')' | b']' | b'}' => profondo -= 1,
                    b';' => break,
                    b',' if profondo == 1 => dopo_virgola = true,
                    b'"' => {
                        let k = stringa(codice, j + 1).unwrap_or("");
                        if dopo_virgola && profondo == 1 && e_una_chiave(k) {
                            trovate.push((riga_di(j), k.to_string()));
                        }
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }
    trovate
}

#[test]
fn ogni_chiave_letta_dalla_finestra_e_nell_elenco_dei_comandi() {
    let note = chiavi_note();
    let sorgenti = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut mancanti = vec![];
    let mut lette = 0;
    for voce in std::fs::read_dir(&sorgenti).unwrap() {
        let file = voce.unwrap().path();
        let nome = file.file_name().unwrap().to_string_lossy().into_owned();
        if !nome.ends_with(".rs") || nome.starts_with("collaudi_") {
            continue;
        }
        let testo = std::fs::read_to_string(&file).unwrap();
        let codice = testo.split("#[cfg(test)]").next().unwrap();   // le prove scrivono risposte finte
        for (riga, chiave) in chiavi_lette(codice) {
            lette += 1;
            if !note.contains(&chiave) {
                mancanti.push(format!("{nome}:{riga} \"{chiave}\""));
            }
        }
    }
    assert!(lette > 100, "il collaudo non trova piu' le chiavi lette ({lette}): e' cambiato il modo di leggerle?");
    assert!(mancanti.is_empty(), "chiavi lette dalla finestra che nessun comando di chiavi.json da': {mancanti:?}");
}

#[test]
fn il_cercatore_trova_le_chiavi_in_ogni_forma() {
    let codice = "let a = testo_di(p, \"name\");\nlet b = numero(&v, \"count\").unwrap_or(0);\n\
                  if d.get(\"choices\").is_some_and(|c| c.contains_key(\"scope\")) {}\n\
                  let c = il_piu(progetti, \"serious\", 1);\nlet e = c_e(&dati, &formato);\nlet f = (si(\"cache\"));\n\
                  fn testo_di(v: &Value, chiave: &str) {}\nlet g = it_en(\"uno\", \"due\");\nlet h = x.get(0);";
    let mut trovate: Vec<String> = chiavi_lette(codice).into_iter().map(|(_, k)| k).collect();
    trovate.sort();
    assert_eq!(trovate, ["cache", "choices", "count", "name", "scope", "serious"]);
}
