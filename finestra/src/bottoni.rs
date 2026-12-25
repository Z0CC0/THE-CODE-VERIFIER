// LA TABELLA DEI BOTTONI (THE COMMAND, 2.13 e regole 26, 44, 107, 143): per ogni bottone della
// finestra, il comando del registro di tcv che lancia, oppure niente e il motivo («a person is needed»)
// per cio' che non e' un comando. I nomi dei bottoni sono quelli delle funzioni di `viste.rs`.
// La finestra non scrive file: ogni cambiamento e' il commit di un comando di tcv.
// Un collaudo di TCV (`tests/test_g12.py`) controlla che ogni comando qui esista nel registro.

pub const BOTTONI: &[(&str, Option<&str>, Option<&str>)] = &[
    // i progetti (e, nello stesso tcv run, la lingua e la vista esperta scelte dalla persona)
    ("rileggi", Some("progetti.list"), None),
    ("dettagli", Some("progetti.read"), None),
    ("leggi_preferenze", Some("preferences.read"), None),
    // Controlla: il progetto scelto in una frase, i quattro numeri, i tre problemi peggiori
    ("leggi_riassunto", Some("summary.read"), None),
    // cosa fare adesso (vista esperta): «copia il comando» mette negli appunti il comando che installa gli strumenti
    ("copia_comando", None, Some("a person is needed")),
    // i report: dove sono, il PDF e il TXT di una verifica vecchia, il riepilogo di tutti i progetti;
    // aprirli (PDF, TXT, HTML, la cartella) e' per una persona
    ("leggi_report", Some("report.read"), None),
    ("scrivi_report", Some("report.write"), None),
    ("crea_riepilogo", Some("progetti.cruscotto"), None),
    ("apri_documento", None, Some("a person is needed")),
    ("apri_riepilogo", None, Some("a person is needed")),
    // la verifica
    ("verifica", Some("progetti.verifica"), None),
    // i risultati
    ("leggi_risultati", Some("risultati.list"), None),
    ("leggi_verdetti", Some("verdetti.list"), None),
    ("apri_risultato", Some("risultati.read"), None),
    ("spiega_risultato", Some("risultati.spiega"), None),
    ("giudica", Some("verdetti.aggiungi"), None),
    ("togli_verdetto", Some("verdetti.elimina"), None),
    // le correzioni
    ("cerca_correzioni", Some("correzioni.list"), None),
    ("applica_correzioni", Some("correzioni.applica"), None),
    // il prompt per Claude: le richieste coi loro campi, il testo rifatto a ogni scelta; COPIA lo mette negli appunti
    ("elenco_prompt", Some("prompt.list"), None),
    ("prepara_prompt", Some("prompt.build"), None),
    ("copia_prompt", None, Some("a person is needed")),
    // le impostazioni (la lingua e la vista esperta sono lo stesso comando, con un parametro diverso)
    ("cambia_lingua", Some("preferences.change"), None),
    ("cambia_esperta", Some("preferences.change"), None),
    ("leggi_impostazioni", Some("settings.read"), None),
    ("cambia_impostazione", Some("settings.cambia"), None),
    ("installa_hook", Some("settings.installa_hook"), None),
    ("rimuovi_hook", Some("settings.rimuovi_hook"), None),
    ("aggiungi_progetto", Some("progetti.aggiungi"), None),
    ("togli_progetto", Some("progetti.togli"), None),
];

/// Il comando di un bottone. Un bottone che non c'e' nella tabella e' un errore di chi scrive la finestra.
pub fn comando(bottone: &str) -> &'static str {
    match BOTTONI.iter().find(|(b, _, _)| *b == bottone) {
        Some((_, Some(c), _)) => c,
        Some((_, None, motivo)) => panic!("il bottone {bottone} non e' un comando: {}", motivo.unwrap_or("")),
        None => panic!("il bottone {bottone} non e' nella tabella BOTTONI"),
    }
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn ogni_bottone_ha_un_comando_o_il_motivo() {
        for (b, c, m) in BOTTONI {
            assert!(c.is_some() != m.is_some(), "{b}: o un comando o un motivo");
            if let Some(c) = c {
                let (area, azione) = c.split_once('.').expect("area.azione");
                assert!(!area.is_empty() && azione.chars().all(|x| x.is_ascii_lowercase() || x == '_'), "{c}");
            }
            if let Some(m) = m {
                assert_eq!(*m, "a person is needed");
            }
        }
    }

    #[test]
    fn i_nomi_dei_bottoni_sono_unici() {
        let mut visti = std::collections::HashSet::new();
        for (b, _, _) in BOTTONI {
            assert!(visti.insert(*b), "{b} due volte");
        }
    }
}
