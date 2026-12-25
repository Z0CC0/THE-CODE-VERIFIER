// La lingua della finestra: italiano o inglese. La sceglie la persona (Impostazioni → Lingua, cioe'
// `preferences.change language=auto|it|en`); la finestra la legge con `preferences.read` (campo `in_use`) e
// cambia subito i testi. Solo TCV_LANG data a chi apre la finestra vince sulla scelta («forzata»): allora
// vale per la finestra e, per eredita' dell'ambiente, per i comandi tcv che lancia; senza, i comandi seguono
// da soli la preferenza salvata. `tcv finestra` passa la lingua di partenza in TCV_FINESTRA_LINGUA, per non
// mostrare un attimo l'altra lingua.
// I testi dei file .slint passano da @tr(...) con le traduzioni in lang/; quelli costruiti qui in Rust da `it_en`.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

static INGLESE: AtomicBool = AtomicBool::new(false);

fn valida(v: &str) -> Option<&'static str> {
    match v.trim().to_ascii_lowercase().as_str() {
        "it" => Some("it"),
        "en" => Some("en"),
        _ => None,
    }
}

/// TCV_LANG data a chi ha aperto la finestra (it o en), se c'e': vince sulla preferenza.
pub fn forzata() -> Option<&'static str> {
    static FORZATA: OnceLock<Option<&'static str>> = OnceLock::new();
    *FORZATA.get_or_init(|| std::env::var("TCV_LANG").ok().as_deref().and_then(valida))
}

/// La lingua con cui partire senza aspettare tcv: TCV_LANG, poi l'indizio di `tcv finestra`.
pub fn di_partenza() -> Option<&'static str> {
    forzata().or_else(|| std::env::var("TCV_FINESTRA_LINGUA").ok().as_deref().and_then(valida))
}

pub fn inglese() -> bool {
    INGLESE.load(Ordering::Relaxed)
}

/// Il testo nella lingua della finestra.
pub fn it_en<'a>(it: &'a str, en: &'a str) -> &'a str {
    if inglese() { en } else { it }
}

/// Mette la finestra in questa lingua (it o en): i testi @tr cambiano subito. Dice se e' cambiata.
pub fn imposta(lingua: &str) -> bool {
    let en = lingua.trim().eq_ignore_ascii_case("en");
    let prima = INGLESE.swap(en, Ordering::Relaxed);
    // "" = i testi originali (italiano); "en" = lang/en
    let _ = slint::select_bundled_translation(if en { "en" } else { "" });
    prima != en
}

#[cfg(test)]
mod prove {
    use std::collections::BTreeSet;
    use std::path::Path;

    /// I testi di @tr("...") di un file .slint (le virgolette scritte \" restano tali, come nel .po).
    fn testi_tr(sorgente: &str) -> Vec<String> {
        let mut fuori = vec![];
        let mut resto = sorgente;
        while let Some(i) = resto.find("@tr(\"") {
            resto = &resto[i + 5..];
            let mut testo = String::new();
            let mut car = resto.char_indices();
            while let Some((j, c)) = car.next() {
                match c {
                    '\\' => {
                        testo.push(c);
                        if let Some((_, d)) = car.next() {
                            testo.push(d);
                        }
                    }
                    '"' => {
                        resto = &resto[j + 1..];
                        break;
                    }
                    _ => testo.push(c),
                }
            }
            fuori.push(testo);
        }
        fuori
    }

    fn slint_in(cartella: &Path, fuori: &mut Vec<std::path::PathBuf>) {
        for voce in std::fs::read_dir(cartella).unwrap() {
            let p = voce.unwrap().path();
            if p.is_dir() {
                slint_in(&p, fuori);
            } else if p.extension().is_some_and(|e| e == "slint") {
                fuori.push(p);
            }
        }
    }

    /// Ogni testo @tr dei file .slint ha la sua traduzione inglese in lang/en (e il .po non ne ha di vecchie).
    #[test]
    fn ogni_testo_ha_la_traduzione_inglese() {
        let radice = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut file = vec![];
        slint_in(&radice.join("ui"), &mut file);
        let mut testi = BTreeSet::new();
        for f in &file {
            testi.extend(testi_tr(&std::fs::read_to_string(f).unwrap()));
        }
        assert!(testi.len() > 100, "{}", testi.len());
        let po = std::fs::read_to_string(radice.join("lang/en/LC_MESSAGES/tcv-finestra.po")).unwrap();
        let mut tradotti = BTreeSet::new();
        let mut ultimo: Option<String> = None;
        for riga in po.lines() {
            if let Some(id) = riga.strip_prefix("msgid \"").and_then(|r| r.strip_suffix('"')) {
                ultimo = Some(id.to_string());
            } else if let Some(t) = riga.strip_prefix("msgstr \"").and_then(|r| r.strip_suffix('"')) {
                if let Some(id) = ultimo.take().filter(|id| !id.is_empty()) {
                    assert!(!t.is_empty(), "traduzione vuota: {id}");
                    tradotti.insert(id);
                }
            }
        }
        let mancanti: Vec<_> = testi.difference(&tradotti).collect();
        assert!(mancanti.is_empty(), "senza traduzione in lang/en: {mancanti:#?}");
        let vecchi: Vec<_> = tradotti.difference(&testi).collect();
        assert!(vecchi.is_empty(), "nel .po ma non piu' nei .slint: {vecchi:#?}");
    }

    #[test]
    fn i_testi_tr_si_leggono_interi() {
        let t = testi_tr(r#"a: @tr("uno {}", x); b: @tr("con \"virgolette\""); c: @tr("tre");"#);
        assert_eq!(t, vec!["uno {}".to_string(), r#"con \"virgolette\""#.to_string(), "tre".to_string()]);
    }
}
