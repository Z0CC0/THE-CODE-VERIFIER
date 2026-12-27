// SI PUO' SEMPLIFICARE (1.2.0): la riga di Controlla, il gruppo dei Problemi, il codice com'e' e come diventa, i bottoni.
// Le risposte sono finte e hanno la forma di quelle di tcv (summary.read, findings.list, findings.read); la finestra non
// si mostra (motore di prova di Slint). Un tcv di una versione prima non ha queste chiavi: la finestra resta com'era.
use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use serde_json::{json, Value};
use slint::platform::Key;
use slint::{ComponentHandle, LogicalSize, Model};

use crate::collaudi_tastiera::{fuoco, tab_fino_a, tutti_con_un_nome};
use crate::collaudi_ui::{avanti, barra, clic, finestra, quanti, Fatti};
use crate::{viste, Principale, Stato, StatoControlla, StatoRisultati, Tema};

const PRIMA: &str = "trovato = False\nfor riga in righe:\n\tif riga.attiva:\n\t\ttrovato = True\n\t\tbreak\n";
const DOPO: &str = "trovato = any(riga.attiva for riga in righe)\n";

fn proposta(cosa: Value) -> Value {
    let mut p = json!({"start": 40, "end": 44, "before": PRIMA, "after": DOPO, "saved": 4, "level": "safe", "risk": null,
                       "places": [["ordini.py", 40, 44]]});
    for (k, v) in cosa.as_object().unwrap() {
        p[k] = v.clone();
    }
    json!({"id": "a1", "name": "any-all ordini.py", "severity": "info", "category": "quality", "path": "ordini.py", "line": 40,
           "message": "un ciclo", "tool": "semplifica", "rule_id": "any-all", "snippet": [[40, "trovato = False"]], "rewrite": p})
}

fn riga(id: &str, saved: i64, stato: &str) -> Value {
    json!({"id": id, "title": format!("Punto {id}"), "message": "", "name": "any-all x.py", "where": "x.py:1", "severity": "info",
           "category": "quality", "baseline": "known", "status": stato, "bucket": "simplify", "saved": saved})
}

fn risposte(righe: Vec<Value>, verdetti: Value) -> Vec<Value> {
    vec![json!({"data": righe}), json!({"data": verdetti})]
}

/// I Problemi sul gruppo SI PUO' SEMPLIFICARE con un punto aperto; i bottoni nuovi scrivono in `fatti`.
fn dettaglio(cosa: Value, largo: f32, alto: f32, scala: f32) -> (Principale, Fatti) {
    let (ui, fatti) = finestra("problemi");
    ui.window().set_size(LogicalSize::new(largo, alto));
    ui.global::<Tema>().set_scala(scala);
    let r = ui.global::<StatoRisultati>();
    r.set_filtro(6);
    let f = fatti.clone();
    r.on_chiedi(move |q| f.borrow_mut().push(format!("chiedi {q}")));
    let f = fatti.clone();
    r.on_non_mi_serve(move || f.borrow_mut().push("non mi serve".into()));
    let f = fatti.clone();
    r.on_rimetti(move || f.borrow_mut().push("rimetti".into()));
    viste::mostra_risultati(&ui, &risposte(vec![riga("a1", 4, "active")], json!([])), "abc".into());
    viste::mostra_spiegazione(&ui, Some(&json!({"text": "T\nx\n\nPerche' e' un problema\nMeno righe da leggere.", "meaning": "Un ciclo."})));
    viste::mostra_risultato(&ui, &proposta(cosa), true);
    avanti(&ui);
    (ui, fatti)
}

/// Gli elementi che si vedono e che per il Narratore si chiamano cosi'.
fn visti(ui: &Principale, nome: &str) -> Vec<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, nome).filter(|e| e.is_valid() && e.size().width > 1.0 && e.size().height > 1.0).collect()
}

fn si_vede(ui: &Principale, nome: &str) -> bool {
    !visti(ui, nome).is_empty()
}

/// Il riquadro di codice con quel titolo: dove comincia e quanto e' grande.
fn riquadro(ui: &Principale, titolo: &str) -> (f32, f32, f32, f32) {
    let e = visti(ui, titolo).into_iter().find(|e| e.accessible_role() == Some(AccessibleRole::Groupbox))
        .unwrap_or_else(|| panic!("non c'e' il riquadro «{titolo}»"));
    let (p, d) = (e.absolute_position(), e.size());
    (p.x, p.y, d.width, d.height)
}

// ---- 1. CONTROLLA

#[test]
fn controlla_ha_una_riga_che_apre_quel_gruppo() {
    let (ui, fatti) = finestra("controlla");
    let c = ui.global::<StatoControlla>();
    let f = fatti.clone();
    c.on_vedi(move |g| f.borrow_mut().push(format!("vedi {g}")));
    let gruppi = json!([{"key": "security", "label": "Sicurezza", "hint": "", "count": 0, "serious": 0}]);
    viste::mostra_riassunto(&ui, &json!({"state": "clean", "verdict": "Tutto bene.", "buckets": gruppi, "not_counted": {"total": 12, "simplify": 12},
        "simplify": {"key": "simplify", "label": "Si puo' semplificare", "hint": "Non sono errori: e' codice piu' lungo del necessario.", "count": 12, "lines": 85}}));
    avanti(&ui);
    let nome = "12 punti si possono semplificare: 85 righe in meno";
    clic(&ui, nome);
    assert_eq!(quanti(&fatti, "vedi simplify"), 1, "{:?}", fatti.borrow());
    // con la tastiera: ci si arriva con Tab e Invio la preme
    tab_fino_a(&ui, "Button", nome);
    tasto_invio(&ui);
    assert_eq!(quanti(&fatti, "vedi simplify"), 2);
    // non e' un quinto numero, e non rimanda alla vista esperta: ha gia' il suo gruppo
    assert_eq!(c.get_gruppi().row_count(), 1);
    assert_eq!(c.get_non_contati(), 0);
    tutti_con_un_nome(&ui, "controlla");
    // con 0 punti, o con un tcv che non lo dice (versione prima), la riga non c'e'
    for d in [json!({"state": "clean", "buckets": gruppi, "simplify": {"count": 0, "lines": 0}}), json!({"state": "clean", "buckets": gruppi})] {
        viste::mostra_riassunto(&ui, &d);
        avanti(&ui);
        assert_eq!(c.get_semplifica().as_str(), "");
        assert!(!si_vede(&ui, nome));
    }
}

fn tasto_invio(ui: &Principale) {
    crate::collaudi_ui::tasto(ui, Key::Return);
}

// ---- 2. IL GRUPPO NEI PROBLEMI

#[test]
fn la_lista_dice_le_righe_in_meno_dal_risparmio_piu_grande() {
    let (ui, _) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    r.set_filtro(6);
    let righe = vec![riga("a", 1, "active"), riga("b", 8, "active"), riga("c", 5, "active")];
    viste::mostra_risultati(&ui, &risposte(righe, json!([])), "abc".into());
    avanti(&ui);
    let ordine: Vec<String> = r.get_risultati().iter().map(|x| x.id.to_string()).collect();
    assert_eq!(ordine, ["b", "c", "a"]);
    assert_eq!(r.get_conteggio().as_str(), "3 punti");
    // il Narratore dice le righe in meno al posto della gravita'
    assert!(si_vede(&ui, "8 righe in meno: Punto b") && si_vede(&ui, "1 riga in meno: Punto a"));
    assert!(!si_vede(&ui, "INFO: Punto b"));
    // un problema vero resta con la sua gravita'
    r.set_filtro(0);
    let vero = json!({"id": "v", "title": "Vero", "severity": "high", "where": "y.py:2", "status": "active", "bucket": "security"});
    viste::mostra_risultati(&ui, &risposte(vec![vero], json!([])), "abc".into());
    avanti(&ui);
    assert!(si_vede(&ui, "GRAVE: Vero"));
    assert_eq!(r.get_conteggio().as_str(), "1 problema");
}

#[test]
fn il_gruppo_vuoto_lo_dice_nella_vista_semplice_e_in_quella_esperta() {
    let (ui, _) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    for esperta in [false, true] {
        ui.global::<Stato>().set_esperta(esperta);
        r.set_filtro(6);
        // cosi' arriva anche il rifiuto di un tcv di una versione prima: nessuna risposta
        viste::mostra_risultati(&ui, &[], "abc".into());
        avanti(&ui);
        assert!(si_vede(&ui, "SI PUÒ SEMPLIFICARE"));
        assert!(si_vede(&ui, "Niente da semplificare: TCV non ha trovato pezzi che si accorciano davvero."), "esperta: {esperta}");
        // la gravita' e il «da rivedere» non c'entrano con cio' che non e' un errore
        assert!(!si_vede(&ui, "DA RIVEDERE") && !si_vede(&ui, "SOPPRESSI"));
        r.set_filtro(0);
        avanti(&ui);
        assert_eq!(si_vede(&ui, "DA RIVEDERE"), esperta);
    }
}

#[test]
fn quelli_messi_da_parte_si_ritrovano_e_si_rimettono() {
    let (ui, fatti) = dettaglio(json!({}), 1400.0, 900.0, 1.0);
    let r = ui.global::<StatoRisultati>();
    assert!(!si_vede(&ui, "MESSI DA PARTE (1)"));
    clic(&ui, "NON MI SERVE");
    assert_eq!(quanti(&fatti, "non mi serve"), 1);
    // il verdetto salvato: il punto sparisce dalla lista e si conta fra quelli messi da parte
    let verdetti = json!([{"id": "a1", "verdict": "false_positive", "reason": "Non mi serve", "reviewer": ""}]);
    viste::mostra_risultati(&ui, &risposte(vec![riga("a1", 4, "active")], verdetti.clone()), "abc".into());
    avanti(&ui);
    assert_eq!((r.get_risultati().row_count(), r.get_messi_da_parte()), (0, 1));
    assert!(si_vede(&ui, "Nient'altro da semplificare: gli altri punti li hai messi da parte."));
    tab_fino_a(&ui, "Checkbox", "MESSI DA PARTE (1)");
    // acceso: c'e' solo lui, e il bottone lo rimette (anche se il controllo dopo l'ha gia' soppresso)
    r.set_da_parte(true);
    viste::mostra_risultati(&ui, &risposte(vec![riga("a1", 4, "suppressed")], verdetti), "abc".into());
    viste::mostra_risultato(&ui, &proposta(json!({})), true);
    avanti(&ui);
    assert_eq!(r.get_risultati().row_count(), 1);
    assert!(!si_vede(&ui, "NON MI SERVE"));
    clic(&ui, "RIMETTILO NELLA LISTA");
    assert_eq!(quanti(&fatti, "rimetti"), 1);
    // tolto l'ultimo verdetto, la vista torna da sola ai punti da fare
    viste::mostra_risultati(&ui, &risposte(vec![riga("a1", 4, "active")], json!([])), "abc".into());
    assert_eq!((r.get_da_parte(), r.get_messi_da_parte(), r.get_risultati().row_count()), (false, 0, 1));
}

// ---- 3. IL DETTAGLIO

#[test]
fn il_dettaglio_mostra_com_e_e_come_diventa() {
    let rischio = "se «righe» e' un file, si legge solo fino al primo";
    let (ui, _) = dettaglio(json!({"level": "check", "risk": rischio, "places": [["ordini.py", 40, 44], ["resi.py", 7, 11]]}), 1900.0, 1200.0, 1.0);
    for nome in ["4 righe in meno", "DA CONTROLLARE", "ATTENZIONE A", "se «righe» è un file, si legge solo fino al primo",
                 "GLI STESSI PASSAGGI ANCHE IN", "resi.py:7", "PERCHÉ CONVIENE"] {
        assert!(si_vede(&ui, nome), "manca «{nome}»");
    }
    // niente gravita', niente domande da problema, e il codice una volta sola
    for nome in ["INFO", "PERCHÉ È UN PROBLEMA", "IL CODICE", "È UN FALSO ALLARME?", "CORREGGILO", "ordini.py:40-44"] {
        assert!(!si_vede(&ui, nome), "non ci deve essere «{nome}»");
    }
    // c'e' posto: affiancati, alla stessa altezza
    let (a, b) = (riquadro(&ui, "COM'È"), riquadro(&ui, "COME DIVENTA"));
    assert!((a.1 - b.1).abs() < 0.5 && b.0 >= a.0 + a.2, "affiancati: {a:?} {b:?}");
    // le righe hanno il numero del file, e i tab sono spazi
    let r = ui.global::<StatoRisultati>();
    let prima: Vec<(String, String)> = r.get_r_prima().iter().map(|x| (x.n.to_string(), x.testo.to_string())).collect();
    assert_eq!(prima.len(), 5);
    assert_eq!(prima[2], ("42".to_string(), "    if riga.attiva:".to_string()));
    // stretto: uno sotto l'altro
    ui.window().set_size(LogicalSize::new(1280.0, 900.0));
    avanti(&ui);
    let (a, b) = (riquadro(&ui, "COM'È"), riquadro(&ui, "COME DIVENTA"));
    assert!((a.0 - b.0).abs() < 0.5 && b.1 >= a.1 + a.3, "uno sotto l'altro: {a:?} {b:?}");
}

#[test]
fn i_tre_livelli_e_un_idea_senza_il_dopo() {
    for (livello, scritta) in [("safe", "FA LA STESSA COSA"), ("check", "DA CONTROLLARE"), ("idea", "UN'IDEA")] {
        let (ui, _) = dettaglio(json!({"level": livello}), 1400.0, 900.0, 1.0);
        assert!(si_vede(&ui, scritta), "{livello}");
        assert!(!si_vede(&ui, "ATTENZIONE A") && !si_vede(&ui, "GLI STESSI PASSAGGI ANCHE IN"));
    }
    let (ui, _) = dettaglio(json!({"level": "idea", "after": null}), 1400.0, 900.0, 1.0);
    riquadro(&ui, "COM'È");
    assert!(!si_vede(&ui, "COME DIVENTA"));
}

#[test]
fn un_problema_vero_e_un_tcv_di_prima_hanno_il_dettaglio_di_sempre() {
    let (ui, _) = dettaglio(json!({}), 1400.0, 900.0, 1.0);
    // dopo uno da semplificare: `rewrite` null, e la chiave che manca
    for rewrite in [Some(Value::Null), None] {
        let mut f = json!({"id": "v", "severity": "high", "category": "security", "path": "y.py", "line": 2, "snippet": [[2, "eval(x)"]]});
        if let Some(v) = rewrite {
            f["rewrite"] = v;
        }
        viste::mostra_risultato(&ui, &f, true);
        avanti(&ui);
        for nome in ["GRAVE", "CORREGGILO", "È UN FALSO ALLARME?", "IL CODICE", "PERCHÉ È UN PROBLEMA"] {
            assert!(si_vede(&ui, nome), "manca «{nome}»");
        }
        for nome in ["COM'È", "COME DIVENTA", "SEMPLIFICALO", "NON MI SERVE", "FA LA STESSA COSA"] {
            assert!(!si_vede(&ui, nome), "non ci deve essere «{nome}»");
        }
    }
}

// ---- 4 E 5. I BOTTONI, LA TASTIERA, IL TESTO GRANDE, L'INGLESE

#[test]
fn i_bottoni_chiedono_a_claude_la_cosa_giusta() {
    let (ui, fatti) = dettaglio(json!({}), 1400.0, 900.0, 1.0);
    clic(&ui, "SPIEGAMELO");
    clic(&ui, "SEMPLIFICALO");
    let f: Vec<String> = fatti.borrow().iter().filter(|x| x.starts_with("chiedi")).cloned().collect();
    assert_eq!(f, ["chiedi explain", "chiedi simplify"]);
}

#[test]
fn il_codice_lungo_scorre_di_lato_con_le_frecce_e_poi_si_passa_oltre() {
    let lungo = format!("x = {}\n", "a + ".repeat(80));
    let (ui, _) = dettaglio(json!({"before": lungo}), 1366.0, 768.0, 1.0);
    tab_fino_a(&ui, "Button", "NON MI SERVE");
    crate::collaudi_ui::tasto(&ui, Key::Tab);
    assert_eq!((fuoco(&ui).ruolo.as_str(), fuoco(&ui).nome.as_str()), ("Groupbox", "COM'È"));
    let mut passi = 0;
    while fuoco(&ui).nome == "COM'È" {
        crate::collaudi_ui::tasto(&ui, Key::RightArrow);
        passi += 1;
        assert!(passi < 200, "la freccia non esce mai dal codice");
    }
    assert!(passi > 5, "prima di uscire scorre: {passi}");
    assert_eq!(fuoco(&ui).nome, "COME DIVENTA");
    // questo ci sta tutto: la freccia passa subito, anche indietro
    crate::collaudi_ui::tasto(&ui, Key::LeftArrow);
    assert_eq!(fuoco(&ui).nome, "COM'È");
    // su e giu' passano come Tab
    crate::collaudi_ui::tasto(&ui, Key::DownArrow);
    assert_eq!(fuoco(&ui).nome, "COME DIVENTA");
    crate::collaudi_ui::tasto(&ui, Key::UpArrow);
    crate::collaudi_ui::tasto(&ui, Key::UpArrow);
    assert_eq!(fuoco(&ui).nome, "NON MI SERVE");
}

#[test]
fn col_testo_al_200_per_cento_niente_esce_dal_pannello() {
    let lungo = format!("x = {}\n", "a + ".repeat(80));
    for (largo, scala, esperta) in [(1366.0, 1.0, false), (1366.0, 2.0, false), (1366.0, 2.0, true), (1280.0, 1.5, false)] {
        let (ui, _) = dettaglio(json!({"before": lungo, "level": "check", "risk": "attento", "places": [["a.py", 1, 2], ["una/cartella/lunga/b.py", 3, 4]]}), largo, 768.0, scala);
        ui.global::<Stato>().set_esperta(esperta);
        ui.global::<StatoRisultati>().set_messi_da_parte(2);
        avanti(&ui);
        let destra = largo - 16.0 + 0.5;   // il margine della finestra attorno al pannello
        for nome in ["TUTTI", "GRAVI", "SICUREZZA", "ERRORI", "LIBRERIE", "CODICE DIFFICILE", "SI PUÒ SEMPLIFICARE", "MESSI DA PARTE (2)",
                     "REPORT", "4 righe in meno", "DA CONTROLLARE", "SPIEGAMELO", "SEMPLIFICALO", "NON MI SERVE", "COM'È", "COME DIVENTA"] {
            // cio' che sta piu' sotto si raggiunge con Tab, e la vista lo segue
            if nome == "COM'È" || nome == "COME DIVENTA" {
                tab_fino_a(&ui, "Groupbox", nome);
            }
            let tutti = visti(&ui, nome);
            assert!(!tutti.is_empty(), "a {largo} col testo {scala} non si vede «{nome}»");
            for e in tutti {
                let fine = e.absolute_position().x + e.size().width;
                assert!(fine <= destra, "a {largo} col testo {scala} «{nome}» finisce a {fine}");
            }
        }
        assert!(barra(&ui, "Corpo::orizzontale").is_none(), "a {largo} col testo {scala} il dettaglio scorre di lato");
        tutti_con_un_nome(&ui, "da semplificare");
    }
    // la finestra piu' stretta col testo piu' grande: i gruppi vanno a capo e restano nel pannello
    let (ui, _) = dettaglio(json!({}), 1180.0, 768.0, 2.25);
    for nome in ["TUTTI", "GRAVI", "SICUREZZA", "ERRORI", "LIBRERIE", "CODICE DIFFICILE", "SI PUÒ SEMPLIFICARE"] {
        let e = visti(&ui, nome).pop().unwrap_or_else(|| panic!("non si vede «{nome}»"));
        let fine = e.absolute_position().x + e.size().width;
        assert!(fine <= 1164.5, "«{nome}» finisce a {fine}");
    }
}

#[test]
fn in_inglese_ogni_pezzo_nuovo_e_tradotto() {
    let (ui, _) = dettaglio(json!({"level": "check", "risk": "a file", "places": [["a.py", 1, 2], ["b.py", 3, 4]]}), 1366.0, 768.0, 2.0);
    slint::select_bundled_translation("en").unwrap();   // solo su questo filo
    ui.global::<StatoRisultati>().set_messi_da_parte(2);
    avanti(&ui);
    let fuori: Vec<String> = visti(&ui, "I DON'T NEED IT").iter().chain(&visti(&ui, "CAN BE SIMPLIFIED"))
        .filter(|e| e.absolute_position().x + e.size().width > 1350.5).map(|e| format!("{:?}", e.accessible_label())).collect();
    // una finestra alta, per vedere tutto il dettaglio insieme
    ui.window().set_size(LogicalSize::new(1366.0, 3000.0));
    avanti(&ui);
    let mancano: Vec<&str> = ["CAN BE SIMPLIFIED", "SET ASIDE (2)", "4 fewer lines", "TO BE CHECKED", "EXPLAIN IT", "SIMPLIFY IT", "I DON'T NEED IT",
        "AS IT IS", "WHAT IT BECOMES", "WATCH OUT FOR", "THE SAME STEPS ALSO IN", "WHY IT IS WORTH IT"].into_iter().filter(|n| !si_vede(&ui, n)).collect();
    slint::select_bundled_translation("").unwrap();
    assert!(mancano.is_empty(), "in inglese mancano {mancano:?}");
    assert!(fuori.is_empty(), "escono dal pannello {fuori:?}");
}
