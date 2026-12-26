// IL PROMPT PER CLAUDE, guidato: le richieste di `prompt.list` (in quattro gruppi: Capire, Controllare, Correggere,
// Migliorare) con i loro campi a bottoni, e il testo di `prompt.build` rifatto a ogni scelta per il progetto scelto.
// La finestra non scrive il prompt e non sa quali scelte ci sono: gruppi, richieste, campi, voci, aiuti e valori
// predefiniti arrivano tutti da `prompt.list`; qui si tiene solo cio' che la persona ha toccato.
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Map, Value};
use slint::{ComponentHandle, Model, SharedString};

use crate::bottoni::comando;
use crate::lingua::inglese;
use crate::tcv;
use crate::viste::{cartella_progetti, errore, in_fondo, modello, numero, progetto_scelto, s, testo_di};
use crate::{Campo, Principale, Richiesta, Stato, StatoPrompt, Voce};

/// Dopo un clic si aspetta un attimo prima di rifare il prompt (cosi' tre clic di fila fanno un comando solo);
/// dopo una lettera scritta un po' di piu'.
const DOPO_UN_CLIC: Duration = Duration::from_millis(120);
const DOPO_UNA_LETTERA: Duration = Duration::from_millis(450);

/// Cosa fare appena le richieste sono lette: sceglierne una, con i problemi gia' scelti e qualche campo gia' messo.
struct Chiesta {
    attivita: String,
    problemi: Option<String>,
    scelte: Vec<(String, String)>,
}

#[derive(Default)]
struct Interno {
    /// Le richieste di `prompt.list`, nel loro ordine (che e' anche quello dei gruppi).
    attivita: Vec<Value>,
    /// I gruppi (id, nome), nell'ordine in cui compaiono.
    gruppi: Vec<(String, String)>,
    gruppo: usize,
    /// La richiesta scelta e i valori dei suoi campi (quelli toccati e i predefiniti).
    scelta: Option<String>,
    valori: HashMap<String, String>,
    /// I problemi scelti nei Problemi (id separati da virgola), per le richieste che li usano.
    problemi: String,
    chiesta: Option<Chiesta>,
    /// Il prompt mostrato non vale piu' (altro progetto, altra lingua): si rifa' quando la vista ricompare.
    vecchio: bool,
    /// Per scartare le risposte vecchie, e per rifare il prompt se nel frattempo e' cambiato qualcosa.
    giro: u64,
    in_corso: bool,
    di_nuovo: bool,
    attesa: slint::Timer,
}

thread_local! {
    static P: RefCell<Interno> = RefCell::new(Interno::default());
}

fn con<R>(f: impl FnOnce(&mut Interno) -> R) -> R {
    P.with(|p| f(&mut p.borrow_mut()))
}

fn attivita(id: &str) -> Option<Value> {
    con(|p| p.attivita.iter().find(|a| testo_di(a, "id") == id).cloned())
}

fn campi_di(a: &Value) -> Vec<Value> {
    a.get("fields").and_then(Value::as_array).cloned().unwrap_or_default()
}

/// Un campo si vede se il suo `show_if` (un altro campo, e il valore con cui non si vede) lo permette.
fn si_vede(campo: &Value, valori: &HashMap<String, String>) -> bool {
    let Some(se) = campo.get("show_if").filter(|v| v.is_object()) else { return true };
    let quale = testo_di(se, "field");
    // `empty`: solo finche' l'altro campo e' vuoto (Su cosa e Quanti non servono coi problemi scelti)
    if se.get("empty") == Some(&Value::Bool(true)) {
        return valori.get(&quale).is_none_or(|v| v.trim().is_empty());
    }
    let non = testo_di(se, "not");
    valori.get(&quale).map(String::as_str) != Some(non.as_str())
}

/// I valori per `si_vede`: quelli dei campi piu' i problemi scelti, che stanno a parte.
fn con_i_problemi(mut valori: HashMap<String, String>, problemi: &str) -> HashMap<String, String> {
    valori.insert("findings".into(), problemi.to_string());
    valori
}

/// La vista Prompt e' comparsa: le richieste si leggono una volta (`prompt.list`), poi restano.
pub fn elenco_prompt(ui: &Principale) {
    if con(|p| !p.attivita.is_empty()) {
        if con(|p| p.chiesta.is_some()) {
            esegui_chiesta(ui);
        } else if con(|p| p.vecchio) {
            rifai(ui, Duration::ZERO);
        }
        return;
    }
    let pr = ui.global::<StatoPrompt>();
    if pr.get_caricando() {
        return;
    }
    pr.set_caricando(true);
    in_fondo(ui, move || tcv::leggi(&[(comando("elenco_prompt"), json!({}))], Some(&cartella_progetti())), |ui, esito| {
        ui.global::<StatoPrompt>().set_caricando(false);
        match esito {
            Ok(v) => {
                let lista = v.first().and_then(|x| x.get("data")).and_then(Value::as_array).cloned().unwrap_or_default();
                let mut gruppi: Vec<(String, String)> = vec![];
                for a in &lista {
                    let g = testo_di(a, "group");
                    if !gruppi.iter().any(|(id, _)| *id == g) {
                        gruppi.push((g, testo_di(a, "group_label")));
                    }
                }
                ui.global::<StatoPrompt>().set_gruppi(modello(gruppi.iter().map(|(_, n)| s(n)).collect()));
                let prima = con(|p| {
                    p.attivita = lista;
                    p.gruppi = gruppi;
                    p.scelta.clone()
                });
                if con(|p| p.chiesta.is_some()) {
                    esegui_chiesta(ui);
                } else if prima.is_some() {
                    // la lingua e' cambiata: la stessa richiesta, con le stesse scelte, nella lingua nuova
                    mostra(ui);
                    rifai(ui, Duration::ZERO);
                } else if let Some(id) = con(|p| p.attivita.first().map(|a| testo_di(a, "id"))) {
                    scegli_richiesta(ui, &id);
                }
            }
            Err(e) => errore(ui, &e),
        }
    });
}

/// Apre la vista Prompt con una richiesta scelta (da Controlla, dai Problemi, da «cosa fare adesso»), i problemi
/// gia' scritti e qualche campo gia' messo; il prompt si fa subito. `problemi` None: quelli di prima, o se la
/// richiesta li vuole per forza, il problema aperto nei Problemi.
pub fn apri_con(ui: &Principale, attivita: &str, problemi: Option<String>, scelte: &[(&str, &str)]) {
    let scelte = scelte.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    con(|p| p.chiesta = Some(Chiesta { attivita: attivita.to_string(), problemi, scelte }));
    ui.global::<Stato>().invoke_vai(s("prompt"));
}

fn esegui_chiesta(ui: &Principale) {
    let Some(c) = con(|p| p.chiesta.take()) else { return };
    if attivita(&c.attivita).is_none() {
        return;
    }
    if let Some(pr) = c.problemi {
        con(|p| p.problemi = pr);
    }
    scegli_richiesta(ui, &c.attivita);
    con(|p| {
        for (k, v) in c.scelte {
            p.valori.insert(k, v);
        }
    });
    mostra(ui);
    rifai(ui, Duration::ZERO);
}

/// Un gruppo toccato: la sua prima richiesta.
pub fn scegli_gruppo(ui: &Principale, indice: i32) {
    let Some(g) = con(|p| p.gruppi.get(indice.max(0) as usize).map(|(id, _)| id.clone())) else { return };
    let Some(id) = con(|p| p.attivita.iter().find(|a| testo_di(a, "group") == g).map(|a| testo_di(a, "id"))) else { return };
    scegli_richiesta(ui, &id);
}

/// Una richiesta toccata: i suoi campi coi valori predefiniti, e il prompt rifatto.
pub fn scegli_richiesta(ui: &Principale, id: &str) {
    let Some(a) = attivita(id) else { return };
    let g = testo_di(&a, "group");
    let mut valori = HashMap::new();
    for c in campi_di(&a) {
        let d = testo_di(&c, "default");
        if !d.is_empty() && testo_di(&c, "type") != "findings" {
            valori.insert(testo_di(&c, "name"), d);
        }
    }
    let usa_problemi = campi_di(&a).iter().any(|c| testo_di(c, "type") == "findings");
    let obbligatori = campi_di(&a).iter().any(|c| testo_di(c, "type") == "findings" && c.get("required") == Some(&Value::Bool(true)));
    con(|p| {
        p.gruppo = p.gruppi.iter().position(|(x, _)| *x == g).unwrap_or(0);
        p.scelta = Some(id.to_string());
        p.valori = valori;
    });
    // una richiesta su un problema solo, senza problema scelto: quello aperto nei Problemi, se c'e'
    if usa_problemi && obbligatori && con(|p| p.problemi.is_empty()) {
        if let Some(aperto) = crate::viste::risultato_aperto() {
            con(|p| p.problemi = aperto);
        }
    }
    mostra(ui);
    rifai(ui, DOPO_UN_CLIC);
}

/// Una voce di un campo a bottoni.
pub fn voce(ui: &Principale, campo: &str, id: &str) {
    con(|p| p.valori.insert(campo.to_string(), id.to_string()));
    mostra(ui);
    rifai(ui, DOPO_UN_CLIC);
}

/// Un campo da scrivere (o una voce pronta sopra di lui). Il campo si aggiorna al suo posto: rifare tutti i campi
/// toglierebbe il cursore a chi sta scrivendo.
pub fn scritto(ui: &Principale, campo: &str, testo: &str) {
    let lettera = con(|p| {
        let prima = p.valori.insert(campo.to_string(), testo.to_string());
        prima.is_some_and(|x| x.chars().count().abs_diff(testo.chars().count()) == 1)
    });
    let campi = ui.global::<StatoPrompt>().get_campi();
    if let Some(n) = (0..campi.row_count()).find(|n| campi.row_data(*n).is_some_and(|c| c.nome == campo)) {
        if let Some(mut c) = campi.row_data(n).filter(|c| c.valore != testo) {
            c.valore = s(testo);
            campi.set_row_data(n, c);
        }
    }
    rifai(ui, if lettera { DOPO_UNA_LETTERA } else { DOPO_UN_CLIC });
}

/// TOGLI accanto ai problemi scelti: li sceglie TCV.
pub fn togli_problemi(ui: &Principale) {
    con(|p| p.problemi.clear());
    mostra(ui);
    rifai(ui, DOPO_UN_CLIC);
}

/// Cio' che la vista mostra: i gruppi, le richieste del gruppo, la richiesta scelta e i suoi campi.
fn mostra(ui: &Principale) {
    let pr = ui.global::<StatoPrompt>();
    let (gruppo, gruppo_id, scelta, valori, problemi) = con(|p| (
        p.gruppo,
        p.gruppi.get(p.gruppo).map(|(id, _)| id.clone()).unwrap_or_default(),
        p.scelta.clone().unwrap_or_default(),
        p.valori.clone(),
        p.problemi.clone(),
    ));
    let valori = con_i_problemi(valori, &problemi);
    pr.set_gruppo(gruppo as i32);
    let richieste: Vec<Richiesta> = con(|p| p.attivita.iter().filter(|a| testo_di(a, "group") == gruppo_id).map(|a| Richiesta {
        id: s(&testo_di(a, "id")),
        titolo: s(&testo_di(a, "title")),
        descrizione: s(&testo_di(a, "description")),
    }).collect());
    pr.set_richieste(modello(richieste));
    pr.set_scelta(s(&scelta));
    let a = attivita(&scelta).unwrap_or(Value::Null);
    pr.set_descrizione(s(&testo_di(&a, "description")));
    let campi: Vec<Campo> = campi_di(&a).iter().filter(|c| si_vede(c, &valori)).map(|c| {
        let nome = testo_di(c, "name");
        // i problemi scelti si mostrano con l'inizio dell'id, come nel prompt
        let valore = if testo_di(c, "type") == "findings" {
            problemi.split(',').map(|x| x.trim().chars().take(8).collect::<String>()).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ")
        } else {
            valori.get(&nome).cloned().unwrap_or_default()
        };
        let voci: Vec<Voce> = c.get("options").and_then(Value::as_array).map(|v| v.iter().map(|o| {
            let id = testo_di(o, "id");
            Voce { accesa: id == valore, id: s(&id), testo: s(&testo_di(o, "label")) }
        }).collect()).unwrap_or_default();
        let rapide: Vec<SharedString> = c.get("quick").and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_str).map(s).collect()).unwrap_or_default();
        Campo {
            genere: match testo_di(c, "type").as_str() { "text" => 1, "long" => 2, "findings" => 3, _ => 0 },
            etichetta: s(&testo_di(c, "label").to_uppercase()),
            aiuto: s(&testo_di(c, "help")),
            obbligatorio: c.get("required") == Some(&Value::Bool(true)),
            segnaposto: s(&testo_di(c, "placeholder")),
            nome: s(&nome),
            valore: s(&valore),
            voci: modello(voci),
            rapide: modello(rapide),
        }
    }).collect();
    pr.set_campi(modello(campi));
}

/// Rifa' il prompt tra `fra` (un altro clic nel frattempo rimanda): `prompt.build` con la richiesta, il progetto
/// e i campi che si vedono.
fn rifai(ui: &Principale, fra: Duration) {
    let debole = ui.as_weak();
    con(|p| {
        p.vecchio = false;
        p.attesa.start(slint::TimerMode::SingleShot, fra.max(Duration::from_millis(1)), move || {
            if let Some(ui) = debole.upgrade() {
                costruisci(&ui);
            }
        });
    });
}

/// Cosa manca perche' il prompt si possa fare (un problema da scegliere, la domanda), o niente.
fn manca(a: &Value, valori: &HashMap<String, String>, problemi: &str) -> Option<&'static str> {
    for c in campi_di(a) {
        if c.get("required") != Some(&Value::Bool(true)) {
            continue;
        }
        match testo_di(&c, "type").as_str() {
            "findings" if problemi.is_empty() => return Some("problema"),
            "long" | "text" if valori.get(&testo_di(&c, "name")).is_none_or(|v| v.trim().is_empty()) => return Some("domanda"),
            _ => {}
        }
    }
    None
}

fn costruisci(ui: &Principale) {
    let pr = ui.global::<StatoPrompt>();
    let Some(p) = progetto_scelto() else {
        pr.set_testo(s(""));
        pr.set_conteggio(s(""));
        pr.set_vecchio(false);
        return;
    };
    let (scelta, valori, problemi) = con(|x| (x.scelta.clone(), x.valori.clone(), x.problemi.clone()));
    let Some(a) = scelta.as_deref().and_then(attivita) else { return };
    if con(|x| x.in_corso) {
        con(|x| x.di_nuovo = true);   // si rifa' appena torna quello in corso
        return;
    }
    if let Some(cosa) = manca(&a, &valori, &problemi) {
        pr.set_testo(s(""));
        pr.set_conteggio(s(""));
        pr.set_vecchio(false);
        pr.set_manca(s(cosa));
        return;
    }
    pr.set_manca(s(""));
    let mut parametri = Map::new();
    parametri.insert("activity".into(), json!(testo_di(&a, "id")));
    parametri.insert("project".into(), json!(testo_di(&p, "id")));
    let visibili = con_i_problemi(valori.clone(), &problemi);
    for c in campi_di(&a).iter().filter(|c| si_vede(c, &visibili)) {
        let nome = testo_di(c, "name");
        let valore = if testo_di(c, "type") == "findings" { problemi.clone() } else { valori.get(&nome).cloned().unwrap_or_default() };
        let valore = valore.trim().to_string();
        if !valore.is_empty() {
            parametri.insert(nome, json!(valore));
        }
    }
    let giro = con(|x| { x.giro += 1; x.in_corso = true; x.di_nuovo = false; x.giro });
    pr.set_costruendo(true);
    let id_progetto = testo_di(&p, "id");
    in_fondo(ui, move || tcv::leggi(&[(comando("prepara_prompt"), Value::Object(parametri))], Some(&cartella_progetti())), move |ui, esito| {
        let pr = ui.global::<StatoPrompt>();
        pr.set_costruendo(false);
        let di_nuovo = con(|x| { x.in_corso = false; x.di_nuovo });
        let altro_progetto = progetto_scelto().map(|p| testo_di(&p, "id")).as_deref() != Some(id_progetto.as_str());
        if di_nuovo || altro_progetto || con(|x| x.giro != giro) {
            rifai(&ui, Duration::ZERO);   // nel frattempo e' cambiato qualcosa: questa risposta e' vecchia
            return;
        }
        match esito {
            Ok(v) => {
                let d = v.into_iter().next().and_then(|x| x.get("data").cloned()).unwrap_or(Value::Null);
                let testo = testo_di(&d, "prompt");
                if pr.get_testo().as_str() != testo {
                    pr.set_copiato(false);
                }
                pr.set_testo(s(&testo));
                pr.set_anteprima(s(&crate::lingua::anteprima(&testo)));
                pr.set_conteggio(s(&conteggio(&d)));
                pr.set_vecchio(false);
            }
            Err(e) => errore(ui, &e),
        }
    });
}

/// «5 problemi nel prompt · 3922 caratteri»; «nessun problema corrisponde» se la richiesta ne cerca e non ce ne sono.
pub fn conteggio(d: &Value) -> String {
    let caratteri = numero(d, "characters").unwrap_or(0);
    let car = if inglese() { format!("{caratteri} characters") } else { format!("{caratteri} caratteri") };
    let dentro = numero(d, "findings_included").unwrap_or(0);
    let tutti = numero(d, "findings_matching").unwrap_or(0);
    let cerca = d.get("choices").and_then(Value::as_object).is_some_and(|c| c.contains_key("scope") || c.contains_key("count"));
    let problemi = match (inglese(), dentro) {
        (_, 0) if !cerca || tutti > 0 => return car,
        (false, 0) => "nessun problema corrisponde".to_string(),
        (true, 0) => "no matching problems".to_string(),
        (false, 1) => "1 problema nel prompt".to_string(),
        (true, 1) => "1 problem in the prompt".to_string(),
        (false, n) => format!("{n} problemi nel prompt"),
        (true, n) => format!("{n} problems in the prompt"),
    };
    format!("{problemi} · {car}")
}

/// Il progetto o la lingua sono cambiati: il prompt mostrato non vale piu' e si rifa' quando la vista c'e'; con la
/// lingua anche le richieste (titoli, campi e voci sono nella lingua di tcv) si rileggono, tenendo le scelte.
pub fn azzera(ui: &Principale, anche_le_richieste: bool) {
    let pr = ui.global::<StatoPrompt>();
    pr.set_testo(s(""));
    pr.set_conteggio(s(""));
    pr.set_copiato(false);
    pr.set_vecchio(false);
    con(|p| p.vecchio = p.scelta.is_some());
    if anche_le_richieste {
        con(|p| { p.attivita.clear(); p.gruppi.clear(); });
        pr.set_gruppi(modello(vec![]));
        pr.set_richieste(modello(vec![]));
        pr.set_campi(modello(vec![]));
    }
    if ui.global::<Stato>().get_vista() == "prompt" {
        elenco_prompt(ui);
    }
}

/// I dati sono cambiati (una rilettura dopo un controllo, un verdetto, un file cambiato dal terminale): il prompt
/// mostrato puo' dire cose vecchie. COPIA si spegne finche' non e' rifatto: subito se la vista Prompt e' aperta,
/// se no quando ricompare.
pub fn dati_cambiati(ui: &Principale) {
    let pr = ui.global::<StatoPrompt>();
    if con(|p| p.scelta.is_none()) || pr.get_testo().is_empty() {
        return;
    }
    pr.set_vecchio(true);
    pr.set_copiato(false);
    if ui.global::<Stato>().get_vista() == "prompt" {
        rifai(ui, Duration::ZERO);
    } else {
        con(|p| p.vecchio = true);
    }
}

/// Collega i bottoni della vista Prompt.
pub fn collega(ui: &Principale) {
    let pr = ui.global::<StatoPrompt>();
    let d = ui.as_weak();
    pr.on_gruppo_scelto(move |i| if let Some(ui) = d.upgrade() { scegli_gruppo(&ui, i) });
    let d = ui.as_weak();
    pr.on_richiesta_scelta(move |id| if let Some(ui) = d.upgrade() { scegli_richiesta(&ui, &id) });
    let d = ui.as_weak();
    pr.on_voce(move |c, id| if let Some(ui) = d.upgrade() { voce(&ui, &c, &id) });
    let d = ui.as_weak();
    pr.on_scritto(move |c, t| if let Some(ui) = d.upgrade() { scritto(&ui, &c, &t) });
    let d = ui.as_weak();
    pr.on_togli_problemi(move || if let Some(ui) = d.upgrade() { togli_problemi(&ui) });
}

#[cfg(test)]
mod prove {
    use super::*;

    /// Punto 10 (1.1.7): dopo un controllo, un verdetto o un file cambiato, il prompt mostrato puo' dire cose
    /// vecchie: COPIA si spegne finche' non e' rifatto, e il prompt si rifa' quando la vista Prompt ricompare
    /// (prima restava quello di prima, pronto da copiare).
    #[test]
    fn con_i_dati_nuovi_il_prompt_di_prima_non_si_copia() {
        crate::collaudi_ui::motore_di_prova();
        let ui = Principale::new().unwrap();
        ui.global::<Stato>().set_vista("problemi".into());
        let pr = ui.global::<StatoPrompt>();
        pr.set_testo("Il prompt di prima".into());
        pr.set_copiato(true);
        con(|p| p.scelta = Some("explain".into()));
        dati_cambiati(&ui);
        assert!(pr.get_vecchio(), "COPIA spento");
        assert!(!pr.get_copiato());
        assert!(con(|p| p.vecchio), "si rifa' quando la vista Prompt ricompare");
        // senza una richiesta scelta non c'e' niente da rifare
        con(|p| { p.scelta = None; p.vecchio = false; });
        pr.set_vecchio(false);
        dati_cambiati(&ui);
        assert!(!pr.get_vecchio());
    }

    #[test]
    fn il_conteggio_dice_quanti_problemi_e_caratteri() {
        let d = json!({"characters": 3922, "findings_included": 10, "findings_matching": 34, "choices": {"count": "10"}});
        assert_eq!(conteggio(&d), "10 problemi nel prompt · 3922 caratteri");
        let d = json!({"characters": 100, "findings_included": 1, "findings_matching": 1, "choices": {}});
        assert_eq!(conteggio(&d), "1 problema nel prompt · 100 caratteri");
        let d = json!({"characters": 100, "findings_included": 0, "findings_matching": 0, "choices": {"scope": "deps"}});
        assert_eq!(conteggio(&d), "nessun problema corrisponde · 100 caratteri");
        assert_eq!(conteggio(&json!({"characters": 5, "findings_included": 0, "findings_matching": 0, "choices": {"mode": "proceed"}})), "5 caratteri");
    }

    #[test]
    fn un_campo_si_nasconde_col_suo_show_if() {
        let c = json!({"name": "after", "show_if": {"field": "mode", "not": "list_only"}});
        let mut v = HashMap::new();
        assert!(si_vede(&c, &v));
        v.insert("mode".to_string(), "list_only".to_string());
        assert!(!si_vede(&c, &v));
        assert!(si_vede(&json!({"name": "x", "show_if": null}), &v));
        // con problemi scelti Su cosa e Quanti («Tutto · I 10 più gravi») non si vedono e non vanno nel prompt
        let su_cosa = json!({"name": "scope", "show_if": {"field": "findings", "empty": true}});
        assert!(si_vede(&su_cosa, &con_i_problemi(HashMap::new(), "")));
        assert!(!si_vede(&su_cosa, &con_i_problemi(HashMap::new(), "aaaa0000bbbb")));
    }

    #[test]
    fn manca_il_problema_o_la_domanda() {
        let a = json!({"fields": [{"name": "findings", "type": "findings", "required": true}]});
        assert_eq!(manca(&a, &HashMap::new(), ""), Some("problema"));
        assert_eq!(manca(&a, &HashMap::new(), "9a5463eb"), None);
        let q = json!({"fields": [{"name": "question", "type": "long", "required": true}]});
        let mut v = HashMap::new();
        v.insert("question".to_string(), "  ".to_string());
        assert_eq!(manca(&q, &v, ""), Some("domanda"));
    }
}
