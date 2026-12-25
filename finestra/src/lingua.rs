// La lingua della finestra: inglese con TCV_LANG=en (la imposta `tcv finestra` quando la lingua e' l'inglese),
// altrimenti italiano. I testi dei file .slint passano da @tr(...) con le traduzioni in lang/; quelli costruiti
// qui in Rust da `it_en`. L'ambiente si eredita: i comandi tcv lanciati dalla finestra parlano la stessa lingua.
use std::sync::OnceLock;

pub fn inglese() -> bool {
    static INGLESE: OnceLock<bool> = OnceLock::new();
    *INGLESE.get_or_init(|| std::env::var("TCV_LANG").map(|v| v.trim().eq_ignore_ascii_case("en")).unwrap_or(false))
}

/// Il testo nella lingua della finestra.
pub fn it_en<'a>(it: &'a str, en: &'a str) -> &'a str {
    if inglese() { en } else { it }
}

/// Sceglie la lingua dei testi @tr: senza questa chiamata Slint userebbe quella del sistema.
pub fn applica() {
    // "" = i testi originali (italiano); "en" = lang/en
    let _ = slint::select_bundled_translation(if inglese() { "en" } else { "" });
}
