// LA TASTIERA E IL NARRATORE (1.1.8, punti 30, 31 e 33), col motore di prova di Slint: la finestra non si mostra.
// Si preme Tab, Invio, Spazio, le frecce e le scorciatoie come le manderebbe Windows, e si guarda chi ha la tastiera
// e come lo chiama il Narratore (il ruolo e il nome che Slint passa ad AccessKit, cioe' a UI Automation).
//
// Prima della 1.1.8 Tab si fermava su due cose invisibili (il campo 0x0 degli appunti e l'area di tutta la finestra),
// i bottoni non si premevano con Invio o Spazio, non si vedeva chi aveva la tastiera e per il Narratore quasi niente
// aveva un nome.
use std::rc::Rc;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use i_slint_core::accessibility::{nearest_accessible_item, AccessibleStringProperty};
use slint::platform::{Key, WindowEvent};
use slint::private_unstable_api::re_exports::WindowInner;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::collaudi_ui::{avanti, centro_di, clic, clic_in, col_ruolo, finestra, quanti, tasto};
use crate::{
    Campo, Correzione, Principale, Risultato, Stato, StatoControlla, StatoCorrezioni, StatoImpostazioni, StatoLingua,
    StatoPrompt, StatoRisultati, Tema,
};

/// Chi ha la tastiera, come lo vede il Narratore: il ruolo, il nome e la misura dell'elemento accessibile piu'
/// vicino (un bottone ha dentro la sua `Tastiera` larga 0: il Narratore dice il bottone).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Fuoco {
    pub ruolo: String,
    pub nome: String,
    largo: f32,
    alto: f32,
}

fn chi_ha_la_tastiera(ui: &Principale) -> Option<Fuoco> {
    let w = WindowInner::from_pub(ui.window());
    let item = w.focus_item.borrow().upgrade()?;
    let a = nearest_accessible_item(item);
    let g = a.geometry();
    Some(Fuoco {
        ruolo: format!("{:?}", a.accessible_role()),
        nome: a.accessible_string_property(AccessibleStringProperty::Label).map(|s| s.to_string()).unwrap_or_default(),
        largo: g.size.width,
        alto: g.size.height,
    })
}

pub(crate) fn fuoco(ui: &Principale) -> Fuoco {
    chi_ha_la_tastiera(ui).expect("qualcuno deve avere la tastiera")
}

/// Un tasto con Ctrl tenuto giu' (Slint tiene i modificatori dai tasti premuti, come fa Windows).
fn con_ctrl(ui: &Principale, t: &str) {
    con(ui, Key::Control, t);
}

/// Un tasto con un modificatore (Ctrl, Alt, Maiuscole) tenuto giu'.
fn con(ui: &Principale, modificatore: Key, t: impl Into<SharedString>) {
    let (w, m, t): (_, SharedString, SharedString) = (ui.window(), modificatore.into(), t.into());
    w.dispatch_event(WindowEvent::KeyPressed { text: m.clone() });
    w.dispatch_event(WindowEvent::KeyPressed { text: t.clone() });
    w.dispatch_event(WindowEvent::KeyReleased { text: t });
    w.dispatch_event(WindowEvent::KeyReleased { text: m });
    avanti(ui);
}

/// Chi ha la tastiera dopo ognuna di `volte` pressioni di quel tasto, dalla finestra appena aperta su quella vista.
fn giro(vista: &str, volte: usize, t: Key) -> Vec<(String, String)> {
    let (ui, _) = finestra(vista);
    (0..volte).map(|_| { tasto(&ui, t); chi_ha_la_tastiera(&ui).map(|f| (f.ruolo, f.nome)).unwrap_or_default() }).collect()
}

/// Tab fino a un elemento con quel ruolo e quel nome (al massimo 60 volte): se non c'e', il collaudo cade.
pub(crate) fn tab_fino_a(ui: &Principale, ruolo: &str, nome: &str) {
    for _ in 0..60 {
        tasto(ui, Key::Tab);
        let f = fuoco(ui);
        if f.ruolo == ruolo && f.nome == nome {
            return;
        }
    }
    panic!("con Tab non si arriva a {ruolo} «{nome}»");
}

/// I ruoli di cio' che si preme o si scrive: un elemento cosi' deve avere un nome per il Narratore.
const ATTIVI: [AccessibleRole; 9] = [
    AccessibleRole::Button,
    AccessibleRole::Checkbox,
    AccessibleRole::Switch,
    AccessibleRole::RadioButton,
    AccessibleRole::Combobox,
    AccessibleRole::Tab,
    AccessibleRole::ListItem,
    AccessibleRole::TextInput,
    AccessibleRole::List,
];

/// Ogni elemento attivo che si vede ha un nome; torna quanti sono (per sapere che il controllo ha guardato qualcosa).
pub(crate) fn tutti_con_un_nome(ui: &Principale, dove: &str) -> usize {
    let mut visti = 0;
    for e in ElementQuery::from_root(ui).match_descendants().find_all() {
        let Some(ruolo) = e.accessible_role() else { continue };
        if !ATTIVI.contains(&ruolo) || e.size().width <= 1.0 || e.size().height <= 1.0 {
            continue;
        }
        visti += 1;
        let nome = e.accessible_label().unwrap_or_default();
        assert!(!nome.trim().is_empty(), "{dove}: un {ruolo:?} senza nome per il Narratore, a {:?}", e.absolute_position());
    }
    visti
}

/// Gli anelli azzurri della tastiera che si vedono adesso (l'elemento `anello` di `Fuoco`): dove e quanto grandi.
fn anelli(ui: &Principale) -> Vec<(f32, f32, f32, f32)> {
    ElementHandle::find_by_element_id(ui, "Fuoco::anello")
        .filter(|e| e.is_valid() && e.size().width > 1.0)
        .map(|e| { let (p, d) = (e.absolute_position(), e.size()); (p.x, p.y, d.width, d.height) })
        .collect()
}

fn un_risultato(titolo: &str, gravita: &str) -> Risultato {
    Risultato { id: titolo.into(), titolo: titolo.into(), dove: "app.py:3".into(), gravita: gravita.into(), ..Default::default() }
}

fn modello<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(v)))
}

// ---- TAB, INVIO, SPAZIO

#[test]
fn tab_passa_dai_pezzi_della_finestra_in_ordine_senza_fermate_invisibili() {
    let (ui, _) = finestra("controlla");
    let mut giro = Vec::new();
    for _ in 0..8 {
        tasto(&ui, Key::Tab);
        let f = fuoco(&ui);
        // niente fermate invisibili: chi ha la tastiera si vede, ha un ruolo e un nome
        assert!(f.largo > 1.0 && f.alto > 1.0, "Tab si e' fermato su una cosa invisibile: {f:?}");
        assert!(f.ruolo != "None" && !f.nome.is_empty(), "Tab si e' fermato su una cosa senza nome: {f:?}");
        giro.push((f.ruolo, f.nome));
    }
    let atteso = [
        ("Button", "Impostazioni"),
        ("Tab", "CONTROLLA"),
        ("Tab", "PROBLEMI"),
        ("Tab", "PROMPT"),
        ("Button", "Progetto alfa"),
        ("Combobox", "Progetto"),
        ("Button", "CONTROLLA"),
        ("Button", "Impostazioni"),   // e si ricomincia: nessuna trappola
    ];
    let giro: Vec<(&str, &str)> = giro.iter().map(|(r, n)| (r.as_str(), n.as_str())).collect();
    assert_eq!(giro, atteso, "l'ordine di Tab: il menu, poi la vista, come si legge");
    // Maiuscole+Tab torna indietro
    tasto(&ui, Key::Backtab);
    assert_eq!(fuoco(&ui).nome, "CONTROLLA");
    assert_eq!(fuoco(&ui).ruolo, "Button");
}

#[test]
fn invio_e_spazio_premono_il_bottone_che_ha_la_tastiera() {
    let (ui, fatti) = finestra("controlla");
    tab_fino_a(&ui, "Button", "CONTROLLA");
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "avvia"), 1, "Invio preme CONTROLLA");
    tasto(&ui, " ");
    assert_eq!(quanti(&fatti, "avvia"), 2, "Spazio preme CONTROLLA");
    // una voce del menu: Invio apre la sua sezione
    tab_fino_a(&ui, "Tab", "PROBLEMI");
    tasto(&ui, Key::Return);
    assert_eq!(ui.global::<Stato>().get_vista().as_str(), "problemi");
}

#[test]
fn un_bottone_spento_non_si_preme_e_tab_lo_salta() {
    let (ui, fatti) = finestra("controlla");
    ui.global::<Stato>().set_scelto(-1);   // senza progetto CONTROLLA e' spento
    avanti(&ui);
    for _ in 0..10 {
        tasto(&ui, Key::Tab);
        let f = fuoco(&ui);
        assert!(!(f.ruolo == "Button" && f.nome == "CONTROLLA"), "Tab non si ferma su CONTROLLA spento");
    }
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "avvia"), 0);
}

#[test]
fn il_bordo_della_tastiera_si_vede_solo_arrivandoci_con_tab() {
    // il clic va al bottone, non alla sua Tastiera: un clic non accende il bordo azzurro (e il primo clic non si perde)
    let (ui, fatti) = finestra("controlla");
    clic(&ui, "CONTROLLA");
    assert_eq!(quanti(&fatti, "avvia"), 1);
    let f = chi_ha_la_tastiera(&ui);
    assert!(f.as_ref().is_none_or(|f| f.nome != "CONTROLLA"), "un clic non da' la tastiera al bottone: {f:?}");
    assert!(anelli(&ui).is_empty(), "dopo un clic nessun bordo azzurro");
    // con Tab il bordo c'e', uno solo, attorno al bottone (3 punti fuori)
    tab_fino_a(&ui, "Button", "CONTROLLA");
    let b = col_ruolo(&ui, AccessibleRole::Button, 10.0).into_iter()
        .find(|e| e.accessible_label().as_deref() == Some("CONTROLLA")).unwrap();
    let visti = anelli(&ui);
    assert_eq!(visti.len(), 1, "{visti:?}");
    let (p, d) = (b.absolute_position(), b.size());
    assert_eq!(visti[0], (p.x - 3.0, p.y - 3.0, d.width + 6.0, d.height + 6.0));
}

// ---- LE SCORCIATOIE

#[test]
fn ctrl_1_2_3_aprono_le_sezioni_ed_esc_torna_indietro() {
    let (ui, _) = finestra("controlla");
    let st = ui.global::<Stato>();
    con_ctrl(&ui, "2");
    assert_eq!(st.get_vista().as_str(), "problemi", "Ctrl+2 apre PROBLEMI");
    con_ctrl(&ui, "3");
    assert_eq!(st.get_vista().as_str(), "prompt", "Ctrl+3 apre PROMPT");
    con_ctrl(&ui, "1");
    assert_eq!(st.get_vista().as_str(), "controlla", "Ctrl+1 apre CONTROLLA");
    // senza Ctrl un 2 non cambia niente
    tasto(&ui, "2");
    assert_eq!(st.get_vista().as_str(), "controlla");
    // Esc dalle impostazioni torna alla sezione di prima, dalle correzioni a Controlla
    con_ctrl(&ui, "3");
    st.invoke_vai("impostazioni".into());
    avanti(&ui);
    tasto(&ui, Key::Escape);
    assert_eq!(st.get_vista().as_str(), "prompt", "Esc dalle impostazioni torna al prompt");
    st.invoke_vai("correzioni".into());
    avanti(&ui);
    tasto(&ui, Key::Escape);
    assert_eq!(st.get_vista().as_str(), "controlla", "Esc dalle correzioni torna a Controlla");
    // in una sezione di lavoro Esc non porta via
    tasto(&ui, Key::Escape);
    assert_eq!(st.get_vista().as_str(), "controlla");
}

#[test]
fn le_scorciatoie_funzionano_anche_scrivendo_ma_non_con_una_domanda_aperta() {
    let (ui, _) = finestra("controlla");
    let st = ui.global::<Stato>();
    let c = ui.global::<StatoControlla>();
    c.set_chiede_cartella(true);   // il campo del dialogo ha la tastiera
    avanti(&ui);
    con_ctrl(&ui, "2");
    assert_eq!(st.get_vista().as_str(), "controlla", "con il dialogo aperto Ctrl+2 non porta via");
    c.set_chiede_cartella(false);
    avanti(&ui);
    // nel campo del prompt
    st.invoke_vai("prompt".into());
    let pr = ui.global::<StatoPrompt>();
    pr.set_campi(modello(vec![Campo { nome: "notes".into(), etichetta: "NOTE".into(), genere: 1, ..Default::default() }]));
    avanti(&ui);
    let campo = col_ruolo(&ui, AccessibleRole::TextInput, 100.0).into_iter()
        .find(|e| e.accessible_read_only() != Some(true)).expect("il campo del prompt");
    clic_in(&ui, centro_di(&campo));
    con_ctrl(&ui, "1");
    assert_eq!(st.get_vista().as_str(), "controlla", "Ctrl+1 anche con la tastiera in un campo");
}

// ---- I PEZZI CON PIU' SCELTE

#[test]
fn la_tendina_si_apre_e_sceglie_con_la_tastiera() {
    let (ui, _) = finestra("controlla");
    let tendina = || col_ruolo(&ui, AccessibleRole::Combobox, 10.0).into_iter().next().expect("la tendina");
    assert_eq!(tendina().accessible_value().as_deref(), Some("alfa"), "il Narratore dice la scelta");
    tab_fino_a(&ui, "Combobox", "Progetto");
    con(&ui, Key::Alt, Key::DownArrow);
    assert_eq!(tendina().accessible_expanded(), Some(true), "Alt+freccia giu' la apre, come in Windows");
    tasto(&ui, Key::DownArrow);   // sulla seconda voce: «Aggiungi una cartella…»
    tasto(&ui, Key::Return);
    assert_eq!(tendina().accessible_expanded(), Some(false), "Invio la chiude");
    assert!(ui.global::<StatoControlla>().get_chiede_cartella(), "Invio sceglie la voce evidenziata");
    // riaperta, Esc la chiude senza cambiare niente
    ui.global::<StatoControlla>().set_chiede_cartella(false);
    avanti(&ui);
    tab_fino_a(&ui, "Combobox", "Progetto");
    tasto(&ui, " ");
    assert_eq!(tendina().accessible_expanded(), Some(true), "Spazio la apre");
    tasto(&ui, Key::Escape);
    assert_eq!(tendina().accessible_expanded(), Some(false));
    assert!(!ui.global::<StatoControlla>().get_chiede_cartella());
    assert_eq!(fuoco(&ui).nome, "Progetto", "chiusa, la tastiera torna alla tendina");
}

#[test]
fn i_segmenti_e_le_leve_si_scelgono_con_la_tastiera() {
    let (ui, fatti) = finestra("impostazioni");
    let f = fatti.clone();
    ui.global::<Stato>().on_cambia_esperta(move |v| f.borrow_mut().push(format!("esperta {v}")));
    let f = fatti.clone();
    ui.global::<StatoLingua>().on_cambia(move |i| f.borrow_mut().push(format!("lingua {i}")));
    ui.global::<StatoLingua>().set_scelta(0);
    avanti(&ui);
    tab_fino_a(&ui, "RadioButton", "ENGLISH");
    tasto(&ui, " ");
    assert_eq!(quanti(&fatti, "lingua 2"), 1, "Spazio sceglie il segmento");
    tab_fino_a(&ui, "Switch", "Vista esperta");
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "esperta true"), 1, "Invio accende la leva");
    // il Narratore la puo' anche premere da se' (l'azione della leva)
    let leva = ElementHandle::find_by_accessible_label(&ui, "Vista esperta")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Switch)).expect("la leva");
    assert_eq!(leva.accessible_checked(), Some(false));
    leva.invoke_accessible_default_action();
    avanti(&ui);
    assert_eq!(quanti(&fatti, "esperta true"), 2);
}

#[test]
fn la_lista_dei_problemi_si_scorre_con_le_frecce_e_si_apre_con_invio() {
    let (ui, fatti) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    r.set_risultati(modello(vec![
        un_risultato("Password scritta nel codice", "high"),
        un_risultato("Libreria vecchia", "medium"),
        un_risultato("Funzione troppo lunga", "low"),
    ]));
    let f = fatti.clone();
    r.on_scegli(move |i| f.borrow_mut().push(format!("scegli {i}")));
    avanti(&ui);
    assert!(anelli(&ui).is_empty());
    tab_fino_a(&ui, "List", "Problemi");
    let riga = |n: &str| col_ruolo(&ui, AccessibleRole::ListItem, 100.0).into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.ends_with(n))).expect("la riga");
    let dentro = |a: (f32, f32, f32, f32), e: &ElementHandle| {
        let (p, d) = (e.absolute_position(), e.size());
        (a.1 - p.y).abs() < 3.0 && (a.3 - d.height).abs() < 4.0
    };
    let visti = anelli(&ui);
    assert!(visti.len() == 1 && dentro(visti[0], &riga("Password scritta nel codice")), "il bordo sulla prima riga: {visti:?}");
    tasto(&ui, Key::DownArrow);
    let visti = anelli(&ui);
    assert!(visti.len() == 1 && dentro(visti[0], &riga("Libreria vecchia")), "il bordo segue la freccia: {visti:?}");
    tasto(&ui, Key::DownArrow);
    assert!(fatti.borrow().iter().all(|f| !f.starts_with("scegli")), "le frecce da sole non aprono niente");
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "scegli 2"), 1, "Invio apre la riga evidenziata (la terza)");
    tasto(&ui, Key::Home);
    tasto(&ui, " ");
    assert_eq!(quanti(&fatti, "scegli 0"), 1, "Home torna alla prima, Spazio la apre");
}

#[test]
fn nella_lista_la_gravita_si_legge_anche_a_parole() {
    let (ui, _) = finestra("problemi");
    ui.global::<StatoRisultati>().set_risultati(modello(vec![un_risultato("Password scritta nel codice", "high")]));
    avanti(&ui);
    let riga = col_ruolo(&ui, AccessibleRole::ListItem, 100.0).into_iter().next().expect("la riga");
    assert_eq!(riga.accessible_label().as_deref(), Some("GRAVE: Password scritta nel codice"), "il Narratore dice la gravita'");
    // e si vede scritta: la pastiglia GRAVE dentro la riga, non solo il pallino colorato
    let (p, d) = (riga.absolute_position(), riga.size());
    let scritta = ElementHandle::find_by_accessible_label(&ui, "GRAVE")
        .filter(|e| e.size().width > 1.0)
        .any(|e| {
            let q = e.absolute_position();
            q.x >= p.x && q.x <= p.x + d.width && q.y >= p.y && q.y <= p.y + d.height
        });
    assert!(scritta, "la parola GRAVE si vede nella riga");
}

// ---- LE DOMANDE TENGONO TAB

#[test]
fn nella_domanda_tab_gira_fra_annulla_e_il_bottone_che_fa() {
    let (ui, fatti) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    r.set_chiede_togli(true);
    avanti(&ui);
    let mut visti = Vec::new();
    for _ in 0..4 {
        tasto(&ui, Key::Tab);
        visti.push(fuoco(&ui).nome);
    }
    // il primo Tab va su ANNULLA (il passo che non fa niente), poi si gira fra i due senza uscire
    assert_eq!(visti, ["ANNULLA", "TOGLI", "ANNULLA", "TOGLI"], "Tab resta nella domanda");
    // Invio con ANNULLA che ha la tastiera preme ANNULLA, non il bottone che fa
    tasto(&ui, Key::Tab);
    assert_eq!(fuoco(&ui).nome, "ANNULLA");
    tasto(&ui, Key::Return);
    assert!(!r.get_chiede_togli());
    assert_eq!(quanti(&fatti, "togli"), 0);
}

#[test]
fn nel_dialogo_della_cartella_tab_gira_fra_campo_leva_e_bottoni() {
    let (ui, fatti) = finestra("controlla");
    let c = ui.global::<StatoControlla>();
    c.set_chiede_cartella(true);
    avanti(&ui);
    assert_eq!(fuoco(&ui).nome, "Cartella da aggiungere", "il campo ha la tastiera e un nome");
    tasto(&ui, Key::Tab);
    assert_eq!(fuoco(&ui).nome, "Non fidato");
    tasto(&ui, " ");
    assert!(c.get_non_fidato(), "Spazio accende la leva");
    tasto(&ui, Key::Tab);
    assert_eq!(fuoco(&ui).nome, "ANNULLA");
    tasto(&ui, Key::Tab);   // AGGIUNGI e' spento (campo vuoto): si torna al campo
    assert_eq!(fuoco(&ui).nome, "Cartella da aggiungere");
    tasto(&ui, Key::Backtab);
    assert_eq!(fuoco(&ui).nome, "ANNULLA", "Maiuscole+Tab torna indietro");
    tasto(&ui, Key::Return);
    assert!(!c.get_chiede_cartella(), "Invio su ANNULLA chiude");
    assert_eq!(quanti(&fatti, "aggiungi"), 0);
}

// ---- LE FRECCE (1.2.0): passano da un pezzo all'altro come Tab, dove un pezzo non le usa per se'

#[test]
fn le_frecce_passano_da_un_pezzo_all_altro_come_tab_in_ogni_vista() {
    for vista in ["controlla", "problemi", "prompt", "correzioni", "impostazioni"] {
        let tab = giro(vista, 45, Key::Tab);
        assert!(tab.iter().collect::<std::collections::HashSet<_>>().len() > 5, "{vista}: il giro di Tab tocca piu' pezzi: {tab:?}");
        assert_eq!(giro(vista, 45, Key::DownArrow), tab, "{vista}: freccia giu' = Tab");
        assert_eq!(giro(vista, 45, Key::UpArrow), giro(vista, 45, Key::Backtab), "{vista}: freccia su = Maiusc+Tab");
    }
}

#[test]
fn destra_e_sinistra_vanno_avanti_e_indietro_e_si_vede_il_bordo() {
    let (ui, _) = finestra("problemi");
    tab_fino_a(&ui, "RadioButton", "GRAVI");
    tasto(&ui, Key::RightArrow);
    assert_eq!(fuoco(&ui).nome, "SICUREZZA");
    assert_eq!(anelli(&ui).len(), 1, "il bordo azzurro segue la freccia");
    tasto(&ui, Key::LeftArrow);
    tasto(&ui, Key::LeftArrow);
    assert_eq!(fuoco(&ui).nome, "TUTTI");
    // con Ctrl, Alt o Maiuscole la freccia non sposta niente
    for m in [Key::Control, Key::Alt, Key::Shift] {
        con(&ui, m, Key::RightArrow);
        assert_eq!(fuoco(&ui).nome, "TUTTI");
    }
}

#[test]
fn dalla_lista_dei_problemi_le_frecce_escono_ai_due_capi_ma_non_tenendole_premute() {
    let (ui, _) = finestra("problemi");
    ui.global::<StatoRisultati>().set_risultati(modello(vec![un_risultato("Uno", "high"), un_risultato("Due", "low")]));
    avanti(&ui);
    tab_fino_a(&ui, "RadioButton", "CODICE DIFFICILE");
    tasto(&ui, Key::Tab);
    while fuoco(&ui).ruolo != "List" { tasto(&ui, Key::DownArrow); }
    tasto(&ui, Key::DownArrow);   // la seconda riga, l'ultima
    assert_eq!(fuoco(&ui).ruolo, "List");
    ui.window().dispatch_event(WindowEvent::KeyPressRepeated { text: Key::DownArrow.into() });
    avanti(&ui);
    assert_eq!(fuoco(&ui).ruolo, "List", "tenuta premuta, la freccia si ferma sull'ultima riga");
    tasto(&ui, Key::DownArrow);
    assert_ne!(fuoco(&ui).ruolo, "List", "premuta ancora sull'ultima riga, esce");
    tasto(&ui, Key::UpArrow);
    assert_eq!(fuoco(&ui).ruolo, "List");
    tasto(&ui, Key::Home);
    tasto(&ui, Key::UpArrow);
    assert_ne!(fuoco(&ui).ruolo, "List", "su dalla prima riga torna a cio' che c'e' prima");
    tasto(&ui, Key::DownArrow);
    assert_eq!(fuoco(&ui).ruolo, "List");
    tasto(&ui, Key::LeftArrow);
    assert_ne!(fuoco(&ui).ruolo, "List", "sinistra esce subito dalla lista");
}

#[test]
fn con_una_domanda_aperta_le_frecce_girano_solo_dentro_la_domanda() {
    let (ui, fatti) = finestra("problemi");
    ui.global::<StatoRisultati>().set_chiede_togli(true);
    avanti(&ui);
    let visti: Vec<String> = [Key::RightArrow, Key::RightArrow, Key::LeftArrow, Key::DownArrow].into_iter()
        .map(|t| { tasto(&ui, t); fuoco(&ui).nome }).collect();
    assert_eq!(visti, ["ANNULLA", "TOGLI", "ANNULLA", "TOGLI"]);
    assert_eq!(quanti(&fatti, "togli"), 0, "le frecce non premono niente");
    // il dialogo della cartella: dal campo si esce con su e giu', destra e sinistra muovono il cursore
    let (ui, _) = finestra("controlla");
    ui.global::<StatoControlla>().set_chiede_cartella(true);
    avanti(&ui);
    tasto(&ui, Key::RightArrow);
    assert_eq!(fuoco(&ui).nome, "Cartella da aggiungere");
    tasto(&ui, Key::DownArrow);
    assert_eq!(fuoco(&ui).nome, "Non fidato");
    tasto(&ui, Key::UpArrow);
    assert_eq!(fuoco(&ui).nome, "Cartella da aggiungere");
}

#[test]
fn nei_testi_lunghi_le_frecce_scorrono_e_ai_due_capi_passano_oltre() {
    let (ui, _) = finestra("prompt");
    let pr = ui.global::<StatoPrompt>();
    // un campo a piu' righe: su e giu' vanno fra le righe, e dall'ultima o dalla prima si esce
    pr.set_campi(modello(vec![Campo {
        nome: "notes".into(), etichetta: "NOTE".into(), genere: 2, valore: "una\ndue\ntre".into(), ..Default::default()
    }]));
    let lungo: String = (0..80).map(|i| format!("riga {i}\n")).collect();
    pr.set_testo(lungo.as_str().into());
    pr.set_anteprima(lungo.as_str().into());
    avanti(&ui);
    tab_fino_a(&ui, "TextInput", "NOTE");
    con(&ui, Key::Control, Key::Home);
    tasto(&ui, Key::DownArrow);
    tasto(&ui, Key::DownArrow);
    assert_eq!(fuoco(&ui).nome, "NOTE", "dalla prima alla terza riga si resta nel campo");
    tasto(&ui, Key::DownArrow);
    assert_ne!(fuoco(&ui).nome, "NOTE", "dalla terza, l'ultima, si esce");
    tab_fino_a(&ui, "TextInput", "NOTE");
    con(&ui, Key::Control, Key::Home);
    tasto(&ui, Key::UpArrow);
    assert_ne!(fuoco(&ui).nome, "NOTE", "su dalla prima riga si esce");
    // il messaggio, che si legge soltanto: la freccia lo scorre fino in fondo, poi esce
    tab_fino_a(&ui, "TextInput", "Il messaggio per Claude");
    let mut passi = 0;
    while fuoco(&ui).nome == "Il messaggio per Claude" {
        tasto(&ui, Key::DownArrow);
        passi += 1;
        assert!(passi < 100, "la freccia non esce mai dal messaggio");
    }
    assert!(passi > 5, "prima di uscire scorre: {passi}");
    tab_fino_a(&ui, "TextInput", "Il messaggio per Claude");
    tasto(&ui, Key::LeftArrow);
    assert_ne!(fuoco(&ui).nome, "Il messaggio per Claude", "sinistra esce subito");
}

// ---- I NOMI PER IL NARRATORE

#[test]
fn ogni_pezzo_attivo_ha_un_nome_per_il_narratore_in_ogni_vista() {
    let (ui, _) = finestra("controlla");
    let st = ui.global::<Stato>();
    assert!(tutti_con_un_nome(&ui, "controlla") >= 6);
    st.set_esperta(true);
    avanti(&ui);
    tutti_con_un_nome(&ui, "controlla esperta");

    st.invoke_vai("problemi".into());
    let r = ui.global::<StatoRisultati>();
    r.set_risultati(modello(vec![un_risultato("Password scritta nel codice", "critical")]));
    r.set_dettaglio(true);
    avanti(&ui);
    tutti_con_un_nome(&ui, "problemi esperta");

    st.invoke_vai("prompt".into());
    let pr = ui.global::<StatoPrompt>();
    pr.set_gruppi(modello(vec![SharedString::from("Capire"), SharedString::from("Correggere")]));
    pr.set_campi(modello(vec![
        Campo {
            nome: "scope".into(), etichetta: "SU COSA".into(), genere: 0,
            voci: modello(vec![crate::Voce { id: "all".into(), testo: "Tutto".into(), accesa: true }]),
            ..Default::default()
        },
        Campo { nome: "notes".into(), etichetta: "NOTE".into(), genere: 2, ..Default::default() },
        Campo { nome: "findings".into(), etichetta: "I PROBLEMI".into(), genere: 3, valore: "abc".into(), ..Default::default() },
    ]));
    pr.set_testo("Il messaggio".into());
    avanti(&ui);
    tutti_con_un_nome(&ui, "prompt");

    st.invoke_vai("impostazioni".into());
    ui.global::<StatoImpostazioni>().set_letto(true);
    avanti(&ui);
    assert!(tutti_con_un_nome(&ui, "impostazioni esperta") >= 10);

    st.invoke_vai("correzioni".into());
    ui.global::<StatoCorrezioni>().set_correzioni(modello(vec![Correzione {
        dove: "requirements.txt".into(), tipo: "versione".into(), dopo: "flask==3.0.0".into(), ..Default::default()
    }]));
    avanti(&ui);
    tutti_con_un_nome(&ui, "correzioni");
}

#[test]
fn una_correzione_e_una_casella_che_si_sceglie_con_spazio() {
    let (ui, fatti) = finestra("correzioni");
    let c = ui.global::<StatoCorrezioni>();
    c.set_correzioni(modello(vec![Correzione {
        dove: "requirements.txt".into(), tipo: "versione".into(), dopo: "flask==3.0.0".into(), ..Default::default()
    }]));
    let f = fatti.clone();
    c.on_scegli(move |i, s| f.borrow_mut().push(format!("scegli {i} {s}")));
    avanti(&ui);
    let casella = col_ruolo(&ui, AccessibleRole::Checkbox, 100.0).into_iter()
        .find(|e| e.accessible_label().is_some_and(|n| n.starts_with("requirements.txt"))).expect("la casella");
    assert_eq!(casella.accessible_checked(), Some(false));
    tab_fino_a(&ui, "Checkbox", "requirements.txt, versione");
    tasto(&ui, " ");
    assert_eq!(quanti(&fatti, "scegli 0 true"), 1);
}

#[test]
fn copia_mette_il_prompt_negli_appunti_anche_col_campo_nascosto_spento() {
    // il campo invisibile che copia ora e' spento (Tab non ci si ferma): copiare deve funzionare lo stesso
    let (ui, fatti) = finestra("prompt");
    let pr = ui.global::<StatoPrompt>();
    pr.set_campi(modello(vec![Campo { nome: "notes".into(), etichetta: "NOTE".into(), genere: 1, ..Default::default() }]));
    pr.set_testo("Il prompt nuovo".into());
    let f = fatti.clone();
    pr.on_scritto(move |_, t| f.borrow_mut().push(format!("scritto {t}")));
    avanti(&ui);
    tab_fino_a(&ui, "Button", "COPIA");
    tasto(&ui, Key::Return);
    assert!(pr.get_copiato());
    // incollato nel campo del prompt, arriva il testo copiato
    let campo = col_ruolo(&ui, AccessibleRole::TextInput, 100.0).into_iter()
        .find(|e| e.accessible_read_only() != Some(true)).expect("il campo del prompt");
    clic_in(&ui, centro_di(&campo));
    con_ctrl(&ui, "v");
    assert_eq!(quanti(&fatti, "scritto Il prompt nuovo"), 1, "negli appunti c'e' il prompt: {:?}", fatti.borrow());
}

// ---- LA GRANDEZZA DEL TESTO

#[test]
fn la_dimensione_testo_di_windows_ingrandisce_le_scritte_e_i_bottoni() {
    let (ui, _) = finestra("controlla");
    let bottone = || {
        col_ruolo(&ui, AccessibleRole::Button, 10.0).into_iter()
            .find(|e| e.accessible_label().as_deref() == Some("CONTROLLA")).expect("CONTROLLA")
    };
    let prima = bottone().size();
    ui.global::<Tema>().set_scala(2.0);
    avanti(&ui);
    let dopo = bottone().size();
    assert!(dopo.height > prima.height && dopo.width > prima.width, "prima {prima:?}, dopo {dopo:?}");
}

#[test]
fn nessuna_scritta_sotto_11_pixel_e_tutte_seguono_la_dimensione_testo() {
    // nei sorgenti: ogni `font-size` e' almeno 11px ed e' moltiplicato per Tema.scala (tranne il marchio)
    let cartella = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut file = vec![];
    for voce in std::fs::read_dir(&cartella).unwrap().chain(std::fs::read_dir(cartella.join("viste")).unwrap()) {
        let p = voce.unwrap().path();
        if p.extension().is_some_and(|e| e == "slint") {
            file.push(p);
        }
    }
    let mut visti = 0;
    for p in file {
        for (n, riga) in std::fs::read_to_string(&p).unwrap().lines().enumerate() {
            let mut resto = riga;
            while let Some(i) = resto.find("font-size:") {
                resto = &resto[i + "font-size:".len()..];
                let valore = resto.split(';').next().unwrap_or("").trim();
                visti += 1;
                if riga.contains("\"THE CODE \"") || riga.contains("\"VERIFIER\"") {
                    continue;   // il marchio resta della sua misura
                }
                assert!(valore.contains("Tema.scala"), "{}:{}: font-size senza Tema.scala: {valore}", p.display(), n + 1);
                // i numeri seguiti da px (non quelli di un confronto come `misura >= 100px`, che sono misure)
                for pezzo in valore.split("px").filter(|s| !s.trim_end().ends_with('=')) {
                    let cifre: String = pezzo.chars().rev().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                    let cifre: String = cifre.chars().rev().collect();
                    if let Ok(px) = cifre.parse::<f32>() {
                        if !pezzo.contains(">=") {
                            assert!(px >= 11.0, "{}:{}: carattere di {px}px, sotto 11", p.display(), n + 1);
                        }
                    }
                }
            }
        }
    }
    assert!(visti > 100, "letti solo {visti} font-size");
}

#[test]
fn nei_problemi_tab_passa_dai_filtri_alla_lista_e_poi_al_problema_aperto() {
    let (ui, _) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    r.set_risultati(modello(vec![un_risultato("Uno", "high"), un_risultato("Due", "low")]));
    r.set_scelto(0);
    r.set_dettaglio(true);
    avanti(&ui);
    tab_fino_a(&ui, "RadioButton", "SI PUÒ SEMPLIFICARE");
    tasto(&ui, Key::Tab);
    assert_eq!((fuoco(&ui).ruolo.as_str(), fuoco(&ui).nome.as_str()), ("List", "Problemi"), "dopo i filtri, la lista");
    tasto(&ui, Key::Tab);
    assert_eq!(fuoco(&ui).nome, "SPIEGAMELO", "dopo la lista, le domande per Claude sul problema aperto");
}
