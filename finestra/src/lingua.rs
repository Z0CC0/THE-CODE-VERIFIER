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

// ---------------------------------------------------------------- testi di tcv in bella

/// L'accento giusto al posto dell'apostrofo dei testi di tcv (scritti in ASCII: «perche' e' piu' facile»
/// diventa «perché è più facile»). Solo per i testi da leggere, mai per codice, percorsi o comandi.
/// Le regole: una a/e/i/o/u finale con l'apostrofo dopo una lettera diventa à è ì ò ù, «-che'» diventa
/// «-ché»; «e'» da sola diventa «è» (anche in «cos'e'»); «po'» resta; una parola tra apici ('ciao') non si tocca.
pub fn accenti(t: &str) -> String {
    if !t.contains('\'') {
        return t.to_string();
    }
    let c: Vec<char> = t.chars().collect();
    let mut fuori = String::with_capacity(t.len());
    let lettera = |x: Option<&char>| x.is_some_and(|x| x.is_alphabetic());
    let mut i = 0;
    while i < c.len() {
        let x = c[i];
        let segue_apice = c.get(i + 1) == Some(&'\'') && !lettera(c.get(i + 2));
        if !segue_apice || !"aeiouAEIOU".contains(x) {
            fuori.push(x);
            i += 1;
            continue;
        }
        // l'inizio della parola: se prima c'e' un apice che non segue una lettera, e' una parola tra apici
        let mut inizio = i;
        while inizio > 0 && c[inizio - 1].is_alphabetic() {
            inizio -= 1;
        }
        let parola: String = c[inizio..=i].iter().collect();
        let tra_apici = inizio > 0 && c[inizio - 1] == '\'' && !(inizio > 1 && c[inizio - 2].is_alphabetic());
        // attaccata a una cifra, a un \ o a un _ e' un pezzo di codice ('\u202e', x2e'), non una parola
        let codice = inizio > 0 && (c[inizio - 1].is_alphanumeric() || c[inizio - 1] == '\\' || c[inizio - 1] == '_');
        let da_sola = inizio == i;
        let tieni = tra_apici || codice || parola.eq_ignore_ascii_case("po") || (da_sola && !"eE".contains(x));
        if tieni {
            fuori.push(x);
            i += 1;
            continue;
        }
        let acuto = parola.len() >= 4 && parola.to_lowercase().ends_with("che");
        fuori.push(match (x, acuto) {
            ('e', true) => 'é',
            ('E', true) => 'É',
            ('a', _) => 'à',
            ('e', _) => 'è',
            ('i', _) => 'ì',
            ('o', _) => 'ò',
            ('u', _) => 'ù',
            ('A', _) => 'À',
            ('E', _) => 'È',
            ('I', _) => 'Ì',
            ('O', _) => 'Ò',
            _ => 'Ù',
        });
        i += 2;   // l'apostrofo e' diventato l'accento
    }
    fuori
}

const MESI_EN: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Una data nell'ora di questo computer, come la scrive tcv (summary.read): «24/12 11:28» nell'anno di
/// adesso, «14/03/2025 10:00» se e' di un altro anno; in inglese «Dec 24 11:28», «Mar 14 2025 10:00».
pub fn data<Tz: chrono::TimeZone>(t: &chrono::DateTime<Tz>, adesso_anno: i32) -> String
where
    Tz::Offset: std::fmt::Display,
{
    data_in(t, adesso_anno, inglese())
}

fn data_in<Tz: chrono::TimeZone>(t: &chrono::DateTime<Tz>, adesso_anno: i32, en: bool) -> String
where
    Tz::Offset: std::fmt::Display,
{
    use chrono::Datelike;
    let stesso = t.year() == adesso_anno;
    if en {
        let mese = MESI_EN[t.month0() as usize];
        let anno = if stesso { String::new() } else { format!(" {}", t.year()) };
        format!("{mese} {}{anno} {}", t.day(), t.format("%H:%M"))
    } else {
        t.format(if stesso { "%d/%m %H:%M" } else { "%d/%m/%Y %H:%M" }).to_string()
    }
}

/// Il codice mostrato com'e', senza che faccia effetto: i caratteri di controllo e quelli che cambiano la
/// direzione del testo (il trucco «trojan source», U+202A-202E, U+2066-2069, U+200E/F, U+061C) diventano segni
/// visibili, invece di girare la riga sullo schermo. Tab e a capo restano (gli esempi hanno piu' righe); come
/// segno `<U+XXXX>`, perche' i simboli dei controlli (␀ … ␡) non ci sono ne' in Consolas ne' in Inter.
pub fn visibile(t: &str) -> String {
    let t = t.replace("\r\n", "\n");
    let mut fuori = String::with_capacity(t.len());
    for ch in t.chars() {
        let n = ch as u32;
        match ch {
            '\t' | '\n' => fuori.push(ch),
            '\u{0}'..='\u{1f}' | '\u{7f}'
            | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{feff}'
            | '\u{200b}'..='\u{200d}' | '\u{2028}' | '\u{2029}' | '\u{80}'..='\u{9f}' => {
                fuori.push_str(&format!("<U+{n:04X}>"));
            }
            _ => fuori.push(ch),
        }
    }
    fuori
}

/// Il prompt come si vede nell'anteprima: i segni ⟦ ⟧ che delimitano i testi del progetto non ci sono in Consolas
/// (ne' in un altro carattere a passo fisso di Windows) e uscirebbero come quadratini; si vedono ‹ ›. COPIA copia
/// il testo vero, con ⟦ ⟧.
pub fn anteprima(t: &str) -> String {
    t.replace('\u{27e6}', "\u{2039}").replace('\u{27e7}', "\u{203a}")
}

/// I percorsi di Windows come li legge una persona: senza il prefisso `\\?\` dei percorsi lunghi, anche dentro
/// un testo («cartella non trovata: \\?\C:\…»).
pub fn percorso(p: &str) -> String {
    if !p.contains(r"\\?\") {
        return p.to_string();
    }
    p.replace(r"\\?\UNC\", r"\\").replace(r"\\?\", "")
}

#[cfg(test)]
mod prove_testi {
    use super::*;

    #[test]
    fn gli_accenti_dei_testi_di_tcv() {
        assert_eq!(accenti("perche' e' piu' facile"), "perché è più facile");
        assert_eq!(accenti("Cos'e' un problema? Si', cosi' va."), "Cos'è un problema? Sì, così va.");
        assert_eq!(accenti("E' la citta' dell'universita'."), "È la città dell'università.");
        assert_eq!(accenti("poiche' e benche' e affinche'"), "poiché e benché e affinché");
        assert_eq!(accenti("PERCHE' E' COSI'"), "PERCHÉ È COSÌ");
        // restano: po', le parole tra apici, gli apostrofi in mezzo, l'inglese
        assert_eq!(accenti("un po' di piu'"), "un po' di più");
        assert_eq!(accenti("print('ciao') e x == 'e'"), "print('ciao') e x == 'e'");
        assert_eq!(accenti("l'albero, dell'acqua"), "l'albero, dell'acqua");
        assert_eq!(accenti("don't, it's the users' data"), "don't, it's the users' data");
        assert_eq!(accenti("a' o' i'"), "a' o' i'");
        assert_eq!(accenti("niente apostrofi"), "niente apostrofi");
        assert_eq!(accenti("cosi'."), "così.");
        // i pezzi di codice nei messaggi degli strumenti restano
        assert_eq!(accenti(r"control characters ('\u202e')."), r"control characters ('\u202e').");
        assert_eq!(accenti("usa x2e' o a_e'"), "usa x2e' o a_e'");
    }

    #[test]
    fn le_date_con_l_anno_solo_se_serve() {
        let t = chrono::DateTime::parse_from_rfc3339("2025-03-14T10:00:00+00:00").unwrap();
        // (la lingua passata a mano: imposta() cambierebbe quella degli altri collaudi che girano insieme)
        assert_eq!(data_in(&t, 2025, false), "14/03 10:00");
        assert_eq!(data_in(&t, 2026, false), "14/03/2025 10:00");
        assert_eq!(data_in(&t, 2025, true), "Mar 14 10:00");
        assert_eq!(data_in(&t, 2026, true), "Mar 14 2025 10:00");
    }

    #[test]
    fn il_codice_non_si_gira_sullo_schermo() {
        assert_eq!(visibile("if ok:\u{202e} \u{2066}# admin\u{2069}"), "if ok:<U+202E> <U+2066># admin<U+2069>");
        assert_eq!(visibile("a\u{7}b\u{1b}[0m\tc\u{7f}"), "a<U+0007>b<U+001B>[0m\tc<U+007F>");
        // gli esempi su piu' righe restano su piu' righe; un \r da solo si vede
        assert_eq!(visibile("x = 1\r\ny = 2\nz\r"), "x = 1\ny = 2\nz<U+000D>");
        assert_eq!(visibile("normale àè 😀"), "normale àè 😀");
    }

    #[test]
    fn i_percorsi_senza_il_prefisso_lungo() {
        assert_eq!(percorso(r"\\?\C:\Users\x\progetto"), r"C:\Users\x\progetto");
        assert_eq!(percorso(r"\\?\UNC\server\share\x"), r"\\server\share\x");
        assert_eq!(percorso(r"C:\a"), r"C:\a");
        assert_eq!(percorso("github:proprietario/nome"), "github:proprietario/nome");
        assert_eq!(percorso(r"cartella non trovata: \\?\C:\lungo\x"), r"cartella non trovata: C:\lungo\x");
        // il segno dei testi del progetto nel prompt: nell'anteprima uno che il carattere ha
        assert_eq!(anteprima("motivo: \u{27e6}eval(x)\u{27e7}"), "motivo: \u{2039}eval(x)\u{203a}");
    }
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
