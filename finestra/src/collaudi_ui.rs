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
    crate::frecce::collega(&ui);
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

// ---- PUNTI 26-29: barre di scorrimento, bottoni che vanno a capo, la barra del titolo

/// La barra di scorrimento con quell'id (`Corpo::verticale`, `Corpo::orizzontale`...) che serve adesso, e quanto
/// il suo pomello e' sceso (o andato a destra) dall'inizio: 0 = in cima. None se non serve: il pomello e' lungo
/// quanto tutta la barra (il contenuto ci sta).
pub(crate) fn barra(ui: &Principale, id: &str) -> Option<(ElementHandle, f32)> {
    let pomelli: Vec<ElementHandle> = ElementHandle::find_by_element_id(ui, "Barra::pomello").collect();
    ElementHandle::find_by_element_id(ui, id).find_map(|b| {
        let (bp, bd) = (b.absolute_position(), b.size());
        if bd.width < 1.0 || bd.height < 1.0 {
            return None;
        }
        let orizzontale = bd.width > bd.height;
        let p = pomelli.iter().find(|t| {
            let c = centro_di(t);
            c.x >= bp.x && c.x <= bp.x + bd.width && c.y >= bp.y && c.y <= bp.y + bd.height && t.size().width > 0.0 && t.size().height > 0.0
        })?;
        let (tp, td) = (p.absolute_position(), p.size());
        let (lungo, traccia, da) = if orizzontale { (td.width, bd.width, tp.x - bp.x) } else { (td.height, bd.height, tp.y - bp.y) };
        (lungo < traccia - 0.5).then_some((b, da))
    })
}

fn rotella(ui: &Principale, dove: LogicalPosition, quanto: f32) {
    ui.window().dispatch_event(WindowEvent::PointerMoved { position: dove });
    ui.window().dispatch_event(WindowEvent::PointerScrolled { position: dove, delta_x: 0.0, delta_y: quanto });
    avanti(ui);
}

#[test]
fn la_tabella_lunga_dei_progetti_scorre_e_la_barra_lo_dice() {
    // punto 26: prima la tabella della vista esperta finiva sotto il bordo, tagliata, senza un segno
    let (ui, _) = finestra("controlla");
    let st = ui.global::<Stato>();
    let progetti: Vec<Progetto> = (0..30).map(|i| Progetto {
        id: format!("p{i}").into(), nome: format!("progetto-{i:02}").into(), sicurezza: 80, difetti: 70, ..Default::default()
    }).collect();
    st.set_progetti(ModelRc::from(Rc::new(VecModel::from(progetti))));
    st.set_esperta(true);
    avanti(&ui);
    let (_, in_cima) = barra(&ui, "Corpo::verticale").expect("con 30 progetti la barra verticale deve comparire");
    assert_eq!(in_cima, 0.0);
    // il motore di prova trova solo cio' che si vede (non tagliato via dal pannello che scorre)
    let si_vede = |nome: &str| ElementHandle::find_by_accessible_label(&ui, nome).any(|e| e.size().width > 1.0);
    let ultimo = || centro(&ui, "progetto-29", None).y;
    assert!(si_vede("progetto-00") && !si_vede("progetto-29"), "l'ultimo progetto parte sotto il bordo");
    // la rotella sul pannello scende fino in fondo: l'ultimo progetto si vede, la barra e' scesa
    rotella(&ui, LogicalPosition::new(800.0, 500.0), -5000.0);
    let (b, giu) = barra(&ui, "Corpo::verticale").unwrap();
    assert!(giu > 0.0, "il pomello della barra segue lo scorrimento ({giu})");
    assert!(ultimo() < 900.0, "in fondo l'ultimo progetto si vede ({})", ultimo());
    // un clic sulla barra sopra il pomello risale di una pagina
    let (p, d) = (b.absolute_position(), b.size());
    clic_in(&ui, LogicalPosition::new(p.x + d.width / 2.0, p.y + 10.0));
    let (_, su) = barra(&ui, "Corpo::verticale").unwrap();
    assert!(su < giu, "un clic sopra il pomello risale ({giu} -> {su})");
    // e senza la tabella (vista semplice, un progetto) la barra non c'e'
    st.set_esperta(false);
    st.set_progetti(ModelRc::from(Rc::new(VecModel::from(vec![Progetto { id: "abc".into(), nome: "alfa".into(), sicurezza: -1, difetti: -1, ..Default::default() }]))));
    avanti(&ui);
    assert!(barra(&ui, "Corpo::verticale").is_none(), "quando tutto ci sta la barra non si vede");
}

#[test]
fn il_voto_non_valutabile_o_parziale_si_legge_dappertutto() {
    // la barra laterale e la tabella della vista esperta: le stesse parole, per chi guarda e per il Narratore
    let (ui, _) = finestra("controlla");
    let st = ui.global::<Stato>();
    st.set_esperta(true);
    let base = Progetto { id: "abc".into(), nome: "alfa".into(), difetti: 90, ..Default::default() };
    for (p, voto, nella_tabella) in [
        (Progetto { sicurezza: -1, non_valutabile: true, ..base.clone() }, "sicurezza non valutabile", "non valutabile"),
        (Progetto { sicurezza: 100, parziale: true, ..base.clone() }, "voto sicurezza 100/100 (parziale)", "parziale"),
        (Progetto { sicurezza: 100, ..base.clone() }, "voto sicurezza 100/100", "100/100"),
        (Progetto { sicurezza: -1, difetti: -1, ..base.clone() }, "mai controllato", "—"),
    ] {
        let codice = if p.difetti >= 0 { ", voto codice 90/100" } else { "" };
        st.set_progetti(ModelRc::from(Rc::new(VecModel::from(vec![p]))));
        avanti(&ui);
        let barra_laterale = ElementHandle::find_by_accessible_label(&ui, "Progetto alfa").next().expect("la scheda del progetto");
        assert_eq!(barra_laterale.accessible_value().unwrap().as_str(), format!("{voto}{codice}"));
        let riga = ElementHandle::find_by_accessible_label(&ui, "alfa")
            .find(|e| e.accessible_role() == Some(AccessibleRole::ListItem)).expect("la riga della tabella");
        assert!(riga.accessible_description().unwrap().starts_with(&format!("{voto}{codice}, gravi")), "{:?}", riga.accessible_description());
        assert!(ElementHandle::find_by_accessible_label(&ui, nella_tabella).next().is_some(), "«{nella_tabella}» nella tabella");
    }
}

#[test]
fn al_200_per_cento_scorre_di_lato_solo_la_tabella() {
    // punto 28: uno schermo 1080p al 200% e' largo 960 punti; la tabella dei progetti non ci sta e scorre di lato
    // da sola, il resto della vista resta largo quanto il pannello (niente barra orizzontale del corpo)
    let (ui, _) = finestra("controlla");
    ui.set_minimo_largo(960.0);
    ui.set_minimo_alto(492.0);
    ui.window().set_size(LogicalSize::new(960.0, 492.0));
    let st = ui.global::<Stato>();
    st.set_esperta(true);
    avanti(&ui);
    assert!(barra(&ui, "Corpo::orizzontale").is_none(), "il corpo di Controlla non deve scorrere di lato a 960 punti");
    rotella(&ui, LogicalPosition::new(700.0, 300.0), -5000.0);
    let (b, in_cima) = barra(&ui, "ScorreDiLato::lato").expect("la tabella stretta ha la sua barra orizzontale");
    assert_eq!(in_cima, 0.0);
    // la rotella sulla barra la porta di lato
    let (p, d) = (b.absolute_position(), b.size());
    let sopra = LogicalPosition::new(p.x + d.width / 2.0, p.y + d.height / 2.0);
    rotella(&ui, sopra, -300.0);
    let (_, di_lato) = barra(&ui, "ScorreDiLato::lato").unwrap();
    assert!(di_lato > 0.0, "la rotella sulla barra sposta la tabella di lato ({di_lato})");
    // larga, la tabella ci sta e la barra non c'e'
    ui.window().set_size(LogicalSize::new(1600.0, 900.0));
    avanti(&ui);
    rotella(&ui, LogicalPosition::new(900.0, 300.0), -5000.0);
    assert!(barra(&ui, "ScorreDiLato::lato").is_none());
}

#[test]
fn e_un_falso_allarme_resta_nel_pannello_anche_stretto() {
    // punto 27: a 1280 punti di larghezza «È UN FALSO ALLARME?» usciva dal pannello del dettaglio
    let (ui, _) = finestra("problemi");
    ui.window().set_size(LogicalSize::new(1280.0, 800.0));
    let r = ui.global::<StatoRisultati>();
    r.set_d_titolo("Un problema con un titolo".into());
    r.set_dettaglio(true);
    avanti(&ui);
    let corpo = ElementHandle::find_by_element_type_name(&ui, "Corpo").last().expect("il dettaglio");
    let (cp, cd) = (corpo.absolute_position(), corpo.size());
    for nome in ["È UN FALSO ALLARME?", "SPIEGAMELO", "CORREGGILO"] {
        let b = ElementHandle::find_by_accessible_label(&ui, nome)
            .find(|e| e.size().width > 1.0 && e.accessible_role() == Some(AccessibleRole::Button))
            .unwrap_or_else(|| panic!("non si vede «{nome}»"));
        let (p, d) = (b.absolute_position(), b.size());
        assert!(p.x >= cp.x && p.x + d.width <= cp.x + cd.width + 0.5,
                "«{nome}» da {} a {} esce dal pannello ({} - {})", p.x, p.x + d.width, cp.x, cp.x + cd.width);
    }
    // e non serve scorrere di lato per vederlo
    assert!(barra(&ui, "Corpo::orizzontale").is_none(), "il dettaglio non deve scorrere di lato a 1280 punti");
}

#[test]
fn report_resta_nel_pannello_col_testo_grande() {
    // «Dimensione testo» di Windows al 200% su un portatile: REPORT usciva dal pannello dei Problemi
    let (ui, _) = finestra("problemi");
    for (largo, scala) in [(1400.0, 1.0), (1366.0, 2.0), (1180.0, 2.25)] {
        ui.window().set_size(LogicalSize::new(largo, 768.0));
        ui.global::<crate::Tema>().set_scala(scala);
        avanti(&ui);
        let b = ElementHandle::find_by_accessible_label(&ui, "REPORT")
            .find(|e| e.size().width > 10.0 && e.size().height > 10.0).expect("REPORT");
        let destra = b.absolute_position().x + b.size().width;
        // 16 punti di margine della finestra e 24 del pannello
        assert!(destra <= largo - 40.0 + 0.5, "a {largo} punti col testo {scala}: REPORT finisce a {destra}");
    }
}

#[test]
fn il_tasto_allarga_sta_dove_lo_cerca_windows() {
    // punto 29: src/barra.rs dice a Windows dov'e' il tasto □ (per i layout di Windows 11) con le misure di
    // ui/principale.slint; se il disegno cambia, i conti di barra.rs vanno rifatti
    let (ui, _) = finestra("controlla");
    let largo = 1400.0;
    let t = ElementHandle::find_by_element_id(&ui, "Principale::allarga").next().expect("il tasto allarga");
    let (p, d) = (t.absolute_position(), t.size());
    assert_eq!((d.width, d.height), (crate::barra::TASTO, crate::barra::ALTA));
    assert_eq!((p.x, p.y), (largo - 2.0 * crate::barra::TASTO, 0.0));
    let z = |x: f32, y: f32| crate::barra::zona(x, y, largo, 1.0, false);
    assert_eq!(z(p.x + d.width / 2.0, d.height / 2.0), crate::barra::Zona::Allarga);
    assert_eq!(z(p.x - d.width / 2.0, d.height / 2.0), crate::barra::Zona::Finestra, "riduci, a sinistra");
    assert_eq!(z(p.x + d.width * 1.5, d.height / 2.0), crate::barra::Zona::Finestra, "chiudi, a destra");
    assert_eq!(z(p.x - 2.0 * d.width, d.height / 2.0), crate::barra::Zona::Titolo);
}

#[test]
fn il_doppio_clic_sulla_barra_del_titolo_ingrandisce_e_ripristina() {
    // punto 29: fuori da Windows (e se la barra di Windows non si collegasse) lo fa Slint
    let (ui, _) = finestra("controlla");
    let doppio = |p: LogicalPosition| {
        let w = ui.window();
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(1000));   // staccato dai clic di prima
        w.dispatch_event(WindowEvent::PointerMoved { position: p });
        for _ in 0..2 {
            w.dispatch_event(WindowEvent::PointerPressed { position: p, button: PointerEventButton::Left });
            i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(30));
            w.dispatch_event(WindowEvent::PointerReleased { position: p, button: PointerEventButton::Left });
            i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(30));
        }
        avanti(&ui);
    };
    assert!(!ui.window().is_maximized());
    doppio(LogicalPosition::new(600.0, 16.0));
    assert!(ui.window().is_maximized(), "il doppio clic sulla striscia ingrandisce");
    doppio(LogicalPosition::new(600.0, 16.0));
    assert!(!ui.window().is_maximized(), "e ripristina");
    // un clic solo non fa niente; un doppio clic sotto la striscia nemmeno
    clic_in(&ui, LogicalPosition::new(600.0, 16.0));
    assert!(!ui.window().is_maximized());
    doppio(LogicalPosition::new(600.0, 300.0));
    assert!(!ui.window().is_maximized());
}
