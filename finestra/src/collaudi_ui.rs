// CLIC E TASTI SULL'INTERFACCIA VERA, col motore di prova di Slint (i-slint-backend-testing): la finestra non si
// mostra sullo schermo, gli eventi arrivano come li manderebbe Windows (puntatore premuto e lasciato in un punto,
// un tasto premuto e lasciato), e si guarda quale callback parte. Niente tcv: i callback si registrano e basta.
//
// Prima della 1.1.7 l'area che ascoltava F5 copriva tutta la finestra e stava sopra tutto: il primo clic serviva
// solo a darle la tastiera, F5 all'avvio e dopo aver scritto in un campo non faceva niente, e in una domanda di
// conferma, dopo un clic, Esc e Invio non funzionavano piu' (punto 1). Il dialogo «Aggiungi una cartella» non dava
// la tastiera al campo e Esc non lo chiudeva (punto 11). La tendina restava «aperta» chiusa con Esc (punto 13).
use std::cell::RefCell;
use std::rc::Rc;

use std::time::Duration;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize, ModelRc, SharedString, VecModel};

use crate::{Principale, Progetto, Stato, StatoControlla, StatoRisultati, StatoVerifica};

pub(crate) type Fatti = Rc<RefCell<Vec<String>>>;

/// Il motore di prova di Slint su questo filo (senza ciclo degli eventi, tempo finto). Gia' acceso (i collaudi
/// sullo stesso filo, con --test-threads=1): resta quello.
pub fn motore_di_prova() {
    let opzioni = i_slint_backend_testing::TestingBackendOptions { mock_time: true, threading: false, ..Default::default() };
    let _ = slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(opzioni)));
}

/// La finestra, mostrata al motore di prova (non sullo schermo), con un progetto scelto e la vista chiesta; i
/// callback che contano scrivono in `fatti`.
pub(crate) fn finestra(vista: &str) -> (Principale, Fatti) {
    motore_di_prova();
    let ui = Principale::new().unwrap();
    ui.window().set_size(LogicalSize::new(1400.0, 900.0));
    let st = ui.global::<Stato>();
    let p = Progetto { id: "abc".into(), nome: "alfa".into(), sicurezza: -1, difetti: -1, ..Default::default() };
    st.set_progetti(ModelRc::from(Rc::new(VecModel::from(vec![p]))));
    st.set_nomi(ModelRc::from(Rc::new(VecModel::from(vec![SharedString::from("alfa")]))));
    st.set_scelto(0);
    ui.global::<StatoControlla>().set_voci(ModelRc::from(Rc::new(VecModel::from(vec![
        SharedString::from("alfa"), SharedString::from("Aggiungi una cartella…")]))));
    st.set_vista(vista.into());
    let fatti: Fatti = Rc::default();
    let f = fatti.clone();
    st.on_rileggi(move || f.borrow_mut().push("rileggi".into()));
    let f = fatti.clone();
    ui.global::<StatoVerifica>().on_avvia(move || f.borrow_mut().push("avvia".into()));
    let f = fatti.clone();
    ui.global::<StatoRisultati>().on_togli(move || f.borrow_mut().push("togli".into()));
    let f = fatti.clone();
    ui.global::<StatoControlla>().on_aggiungi(move || f.borrow_mut().push("aggiungi".into()));
    ui.show().unwrap();
    avanti(&ui);
    (ui, fatti)
}

/// Fa girare cio' che Slint fa tra un evento e l'altro (i `changed`, le animazioni).
pub(crate) fn avanti(_ui: &Principale) {
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
    slint::platform::update_timers_and_animations();
}

/// Gli elementi con quel ruolo che si vedono (larghi piu' di `largo`), dal primo all'ultimo nell'albero.
pub(crate) fn col_ruolo(ui: &Principale, ruolo: AccessibleRole, largo: f32) -> Vec<ElementHandle> {
    ElementQuery::from_root(ui).match_descendants().match_accessible_role(ruolo).find_all().into_iter()
        .filter(|e| e.size().width > largo && e.size().height > 1.0)
        .collect()
}

pub(crate) fn centro_di(e: &ElementHandle) -> LogicalPosition {
    let (p, d) = (e.absolute_position(), e.size());
    LogicalPosition::new(p.x + d.width / 2.0, p.y + d.height / 2.0)
}

pub(crate) fn clic_in(ui: &Principale, p: LogicalPosition) {
    let w = ui.window();
    w.dispatch_event(WindowEvent::PointerMoved { position: p });
    w.dispatch_event(WindowEvent::PointerPressed { position: p, button: PointerEventButton::Left });
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(50));
    w.dispatch_event(WindowEvent::PointerReleased { position: p, button: PointerEventButton::Left });
    avanti(ui);
}

/// Il centro di un elemento che si vede, col suo nome accessibile (un bottone, un testo) e, se detto, il ruolo.
/// Dalla 1.1.8 anche la scatola di una domanda si chiama come il suo titolo (per il Narratore): chi vuole il titolo
/// chiede il ruolo Text.
pub(crate) fn centro(ui: &Principale, nome: &str, ruolo: Option<AccessibleRole>) -> LogicalPosition {
    let visti: Vec<ElementHandle> = ElementHandle::find_by_accessible_label(ui, nome)
        .filter(|e| e.is_valid() && e.size().width > 1.0 && e.size().height > 1.0)
        .filter(|e| ruolo.is_none() || e.accessible_role() == ruolo)
        .collect();
    // se ce n'e' piu' d'uno (lo stesso testo nel menu e nella vista), quello piu' in basso a destra
    let e = visti.iter().max_by(|a, b| {
        let (pa, pb) = (a.absolute_position(), b.absolute_position());
        (pa.y + pa.x).total_cmp(&(pb.y + pb.x))
    }).unwrap_or_else(|| panic!("non si vede «{nome}»"));
    centro_di(e)
}

pub(crate) fn clic(ui: &Principale, nome: &str) {
    clic_in(ui, centro(ui, nome, Some(AccessibleRole::Button)));
}

pub(crate) fn tasto(ui: &Principale, t: impl Into<SharedString>) {
    let t: SharedString = t.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: t.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: t });
    avanti(ui);
}

pub(crate) fn scrivi(ui: &Principale, testo: &str) {
    for c in testo.chars() {
        tasto(ui, SharedString::from(c.to_string().as_str()));
    }
}

pub(crate) fn quanti(fatti: &Fatti, cosa: &str) -> usize {
    fatti.borrow().iter().filter(|f| f.as_str() == cosa).count()
}

#[test]
fn il_primo_clic_non_va_perso() {
    let (ui, fatti) = finestra("controlla");
    clic(&ui, "CONTROLLA");
    assert_eq!(quanti(&fatti, "avvia"), 1, "il primo clic su CONTROLLA deve partire: {:?}", fatti.borrow());
}

#[test]
fn f5_funziona_all_avvio() {
    let (ui, fatti) = finestra("controlla");
    tasto(&ui, Key::F5);
    assert_eq!(quanti(&fatti, "rileggi"), 1, "F5 all'avvio, senza clic prima");
}

#[test]
fn f5_funziona_dopo_aver_scritto_in_un_campo() {
    let (ui, fatti) = finestra("controlla");
    ui.global::<StatoControlla>().set_chiede_cartella(true);
    avanti(&ui);
    // prima un clic sul fondo, poi un clic nel campo (il dialogo e' l'ultimo nell'albero) e si scrive
    clic_in(&ui, centro(&ui, "Aggiungi una cartella", Some(AccessibleRole::Text)));
    let campo = col_ruolo(&ui, AccessibleRole::TextInput, 100.0).pop().expect("il campo del dialogo");
    clic_in(&ui, centro_di(&campo));
    scrivi(&ui, "C:/progetti/x");
    assert_eq!(ui.global::<StatoControlla>().get_cartella().as_str(), "C:/progetti/x", "il primo clic nel campo deve dargli la tastiera");
    tasto(&ui, Key::F5);
    assert_eq!(quanti(&fatti, "rileggi"), 1, "F5 anche con la tastiera in un campo");
    assert_eq!(ui.global::<StatoControlla>().get_cartella().as_str(), "C:/progetti/x", "F5 non scrive nel campo");
}

#[test]
fn la_domanda_tiene_esc_e_invio_anche_dopo_un_clic() {
    let (ui, fatti) = finestra("problemi");
    let r = ui.global::<StatoRisultati>();
    // Esc dopo un clic dentro la domanda (sul titolo): la domanda si chiude, niente si toglie
    r.set_chiede_togli(true);
    avanti(&ui);
    clic_in(&ui, centro(&ui, "Togliere il verdetto?", Some(AccessibleRole::Text)));
    assert!(r.get_chiede_togli(), "un clic dentro la domanda non la chiude");
    tasto(&ui, Key::Escape);
    assert!(!r.get_chiede_togli(), "Esc dopo un clic dentro la domanda la deve chiudere");
    assert_eq!(quanti(&fatti, "togli"), 0);
    // Invio dopo un clic: fa
    r.set_chiede_togli(true);
    avanti(&ui);
    clic_in(&ui, centro(&ui, "Togliere il verdetto?", Some(AccessibleRole::Text)));
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "togli"), 1, "Invio dopo un clic dentro la domanda deve fare");
    assert!(!r.get_chiede_togli());
    // e ANNULLA al primo clic
    r.set_chiede_togli(true);
    avanti(&ui);
    clic(&ui, "ANNULLA");
    assert!(!r.get_chiede_togli(), "il primo clic su ANNULLA deve chiudere la domanda");
}

#[test]
fn il_dialogo_della_cartella_ha_la_tastiera_esc_chiude_invio_aggiunge() {
    let (ui, fatti) = finestra("controlla");
    let c = ui.global::<StatoControlla>();
    c.set_chiede_cartella(true);
    avanti(&ui);
    scrivi(&ui, "D:/sito");
    assert_eq!(c.get_cartella().as_str(), "D:/sito", "appena aperto, il campo ha la tastiera");
    tasto(&ui, Key::Return);
    assert_eq!(quanti(&fatti, "aggiungi"), 1, "Invio aggiunge");
    tasto(&ui, Key::Escape);
    assert!(!c.get_chiede_cartella(), "Esc chiude il dialogo");
    // chiuso il dialogo, F5 funziona ancora
    tasto(&ui, Key::F5);
    assert_eq!(quanti(&fatti, "rileggi"), 1);
}

// ---- SOLO DOPO LA 1.1.7 (sotto: cose che prima non c'erano; il banco con l'interfaccia vecchia si ferma qui)

#[test]
fn l_errore_della_cartella_si_legge_dentro_il_dialogo() {
    let (ui, _) = finestra("controlla");
    let c = ui.global::<StatoControlla>();
    c.set_chiede_cartella(true);
    c.set_errore_cartella("projects.add: source: cartella che non c'e'".into());
    avanti(&ui);
    let errore = centro(&ui, "projects.add: source: cartella che non c'e'", None);
    let scatola = centro(&ui, "Aggiungi una cartella", Some(AccessibleRole::Text));
    let annulla = centro(&ui, "ANNULLA", Some(AccessibleRole::Button));
    // dentro la scatola del dialogo: fra il titolo e i bottoni, non dietro il velo
    assert!(errore.y > scatola.y && errore.y < annulla.y, "errore a {errore:?}, titolo a {scatola:?}, ANNULLA a {annulla:?}");
    // e mentre aggiunge, AGGIUNGI non riparte
    c.set_cartella("D:/sito".into());
    c.set_aggiungendo(true);
    avanti(&ui);
    tasto(&ui, Key::Return);
    assert!(c.get_chiede_cartella());
}

#[test]
fn la_tendina_torna_chiusa_anche_con_esc_o_un_clic_fuori() {
    let (ui, _) = finestra("controlla");
    clic_in(&ui, LogicalPosition::new(1300.0, 850.0));   // un clic sul vuoto prima: qui si prova Esc, non il primo clic
    let tendina = || col_ruolo(&ui, AccessibleRole::Combobox, 10.0).into_iter().next().expect("la tendina dei progetti");
    let dentro = centro_di(&tendina());
    assert_eq!(tendina().accessible_expanded(), Some(false));
    clic_in(&ui, dentro);
    assert_eq!(tendina().accessible_expanded(), Some(true), "aperta col clic");
    tasto(&ui, Key::Escape);
    assert_eq!(tendina().accessible_expanded(), Some(false), "chiusa con Esc torna chiusa");
    clic_in(&ui, dentro);
    assert_eq!(tendina().accessible_expanded(), Some(true));
    clic_in(&ui, LogicalPosition::new(1300.0, 850.0));
    assert_eq!(tendina().accessible_expanded(), Some(false), "chiusa con un clic fuori torna chiusa");
}

#[test]
fn copia_non_copia_un_prompt_vecchio() {
    let (ui, _) = finestra("prompt");
    let pr = ui.global::<crate::StatoPrompt>();
    pr.set_testo("Il prompt di prima".into());
    pr.set_vecchio(true);   // i dati sono cambiati e il prompt si sta rifacendo (prompt::dati_cambiati)
    avanti(&ui);
    clic_in(&ui, LogicalPosition::new(150.0, 800.0));   // un clic sul vuoto prima: qui si prova COPIA, non il primo clic
    clic(&ui, "COPIA");
    assert!(!pr.get_copiato(), "COPIA spento finche' il prompt e' vecchio");
    pr.set_vecchio(false);
    avanti(&ui);
    clic(&ui, "COPIA");
    assert!(pr.get_copiato(), "rifatto, COPIA copia");
}

#[test]
fn senza_nessuno_con_la_tastiera_la_finestra_la_riprende() {
    // un campo che sparisce mentre ha la tastiera (qui: i campi del prompt rifatti) la porta via con se'
    let (ui, fatti) = finestra("prompt");
    let pr = ui.global::<crate::StatoPrompt>();
    let campo = crate::Campo { nome: "notes".into(), etichetta: "NOTE".into(), genere: 1, ..Default::default() };
    pr.set_campi(ModelRc::from(Rc::new(VecModel::from(vec![campo]))));
    avanti(&ui);
    let f = fatti.clone();
    pr.on_scritto(move |_, t| f.borrow_mut().push(format!("scritto {t}")));
    // il campo da scrivere (a destra c'e' il testo del prompt, che si legge e basta)
    let campo = col_ruolo(&ui, AccessibleRole::TextInput, 100.0).into_iter()
        .find(|e| e.accessible_read_only() != Some(true)).expect("il campo del prompt");
    clic_in(&ui, centro_di(&campo));
    scrivi(&ui, "x");
    assert_eq!(quanti(&fatti, "scritto x"), 1, "il campo ha la tastiera");
    pr.set_campi(ModelRc::from(Rc::new(VecModel::from(Vec::<crate::Campo>::new()))));
    avanti(&ui);
    // Slint 1.19: sparito l'elemento con la tastiera, nessuno la ha e i tasti non arrivano a nessuno (F5 compreso)
    tasto(&ui, Key::F5);
    assert_eq!(quanti(&fatti, "rileggi"), 0, "se Slint cambia e la tastiera torna da sola, il battito non serve piu'");
    crate::viste::tastiera(&ui);   // il battito di ogni secondo
    tasto(&ui, Key::F5);
    assert_eq!(quanti(&fatti, "rileggi"), 1, "dopo il battito F5 torna a funzionare");
}
