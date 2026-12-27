// LA TABELLA DEI BOTTONI, BUTTONS (THE COMMAND, 2.13 e regole 26, 44, 107, 143): per ogni bottone della
// finestra, il comando del registro di tcv che lancia, oppure niente e il motivo («a person is needed»)
// per cio' che non e' un comando. I nomi dei bottoni sono quelli delle funzioni di `viste.rs`.
// La finestra non scrive file: ogni cambiamento e' il commit di un comando di tcv.
// Un collaudo di TCV (`tests/test_g12.py`) controlla che ogni comando qui esista nel registro.

pub const BUTTONS: &[(&str, Option<&str>, Option<&str>)] = &[
    // i progetti (e, nello stesso tcv run, la lingua e la vista esperta scelte dalla persona)
    ("rileggi", Some("projects.list"), None),
    ("dettagli", Some("projects.read"), None),
    ("leggi_preferenze", Some("preferences.read"), None),
    // Controlla: il progetto scelto in una frase, i quattro numeri, i tre problemi peggiori
    ("leggi_riassunto", Some("summary.read"), None),
    // cosa fare adesso (vista esperta): «copia il comando» mette negli appunti il comando che installa gli strumenti
    ("copia_comando", None, Some("a person is needed")),
    // i report: dove sono, il PDF e il TXT di una verifica vecchia, il riepilogo di tutti i progetti;
    // aprirli (PDF, TXT, HTML, la cartella) e' per una persona
    ("leggi_report", Some("report.read"), None),
    ("scrivi_report", Some("report.write"), None),
    ("crea_riepilogo", Some("projects.dashboard"), None),
    ("apri_documento", None, Some("a person is needed")),
    ("apri_riepilogo", None, Some("a person is needed")),
    // la verifica
    ("verifica", Some("projects.verify"), None),
    // i risultati
    ("leggi_risultati", Some("findings.list"), None),
    ("leggi_verdetti", Some("verdicts.list"), None),
    ("apri_risultato", Some("findings.read"), None),
    ("spiega_risultato", Some("findings.explain"), None),
    ("giudica", Some("verdicts.add"), None),
    ("togli_verdetto", Some("verdicts.delete"), None),
    // si puo' semplificare: NON MI SERVE salva un verdetto col motivo gia' scritto, RIMETTILO NELLA LISTA lo toglie
    ("non_mi_serve", Some("verdicts.add"), None),
    ("rimetti", Some("verdicts.delete"), None),
    // le correzioni
    ("cerca_correzioni", Some("fixes.list"), None),
    ("applica_correzioni", Some("fixes.apply"), None),
    // il prompt per Claude: le richieste coi loro campi, il testo rifatto a ogni scelta; COPIA lo mette negli appunti
    ("elenco_prompt", Some("prompt.list"), None),
    ("prepara_prompt", Some("prompt.build"), None),
    ("copia_prompt", None, Some("a person is needed")),
    // le impostazioni (la lingua e la vista esperta sono lo stesso comando, con un parametro diverso); alla chiusura,
    // ancora lui ricorda misura, posizione e «ingrandita» della finestra (src/schermo.rs)
    ("cambia_lingua", Some("preferences.change"), None),
    ("cambia_esperta", Some("preferences.change"), None),
    ("ricorda_finestra", Some("preferences.change"), None),
    ("leggi_impostazioni", Some("settings.read"), None),
    ("cambia_impostazione", Some("settings.change"), None),
    ("installa_hook", Some("settings.install_hook"), None),
    ("rimuovi_hook", Some("settings.remove_hook"), None),
    ("aggiungi_progetto", Some("projects.add"), None),
    ("togli_progetto", Some("projects.remove"), None),
];

/// Il comando di un bottone. Un bottone che non c'e' nella tabella e' un errore di chi scrive la finestra.
pub fn comando(bottone: &str) -> &'static str {
    match BUTTONS.iter().find(|(b, _, _)| *b == bottone) {
        Some((_, Some(c), _)) => c,
        Some((_, None, motivo)) => panic!("il bottone {bottone} non e' un comando: {}", motivo.unwrap_or("")),
        None => panic!("il bottone {bottone} non e' nella tabella BUTTONS"),
    }
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn ogni_bottone_ha_un_comando_o_il_motivo() {
        for (b, c, m) in BUTTONS {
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
        for (b, _, _) in BUTTONS {
            assert!(visti.insert(*b), "{b} due volte");
        }
    }
}
