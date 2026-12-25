// IL PROMPT PER CLAUDE: le attivita' di `prompt.list` e il testo di `prompt.build` per il progetto scelto.
// La finestra non scrive il prompt: lo scrive tcv con i dati dell'ultima verifica. Qui si scelgono solo i
// parametri che l'attivita' usa (quelli che `prompt.list` le da') e si mostra cio' che torna.
use std::cell::RefCell;

use serde_json::{json, Map, Value};
use slint::{ComponentHandle, SharedString};

use crate::bottoni::comando;
use crate::lingua::{inglese, it_en};
use crate::tcv;
use crate::viste::{cartella_progetti, in_fondo, messaggio, modello, numero, progetto_scelto, s, testo_di};
use crate::{Attivita, Principale, Stato, StatoPrompt};

/// Le gravita' che `prompt.build severity=` accetta, dalla piu' grave.
const GRAVITA: [&str; 5] = ["critical", "high", "medium", "low", "info"];

/// Cosa fare appena le attivita' sono lette: sceglierne una (per id), scrivere i risultati, preparare subito.
struct Richiesta {
    attivita: String,
    risultati: Option<String>,
    prepara: bool,
}

#[derive(Default)]
struct Interno {
    /// Le attivita' di `prompt.list`, con i loro parametri.
    attivita: Vec<Value>,
    /// Con un'attivita' la cui gravita' predefinita e' quella del progetto, la prima voce e' «del progetto».
    gravita_del_progetto: bool,
    richiesta: Option<Richiesta>,
}

thread_local! {
    static P: RefCell<Interno> = RefCell::new(Interno::default());
}

fn con<R>(f: impl FnOnce(&mut Interno) -> R) -> R {
    P.with(|p| f(&mut p.borrow_mut()))
}

/// La vista Prompt e' comparsa: le attivita' si leggono una volta (`prompt.list`), poi restano.
pub fn elenco_prompt(ui: &Principale) {
    if con(|p| !p.attivita.is_empty()) {
        esegui_richiesta(ui);
        return;
    }
    let pr = ui.global::<StatoPrompt>();
    if pr.get_caricando() {
        return;
    }
    pr.set_caricando(true);
    let dove = cartella_progetti();
    in_fondo(ui, move || tcv::leggi(&[(comando("elenco_prompt"), json!({}))], Some(&dove)), |ui, esito| {
        let pr = ui.global::<StatoPrompt>();
        pr.set_caricando(false);
        match esito {
            Ok(v) => {
                let lista = v.first().and_then(|x| x.get("data")).and_then(Value::as_array).cloned().unwrap_or_default();
                let righe: Vec<Attivita> = lista.iter().map(|a| Attivita {
                    id: s(&testo_di(a, "id")),
                    titolo: s(&testo_di(a, "title")),
                    descrizione: s(&testo_di(a, "description")),
                }).collect();
                con(|p| p.attivita = lista);
                pr.set_attivita(modello(righe));
                if con(|p| p.richiesta.is_some()) {
                    esegui_richiesta(ui);
                } else if pr.get_scelta() < 0 {
                    scegli_attivita(ui, 0);
                }
            }
            Err(e) => messaggio(ui, &e, true),
        }
    });
}

/// Apre la vista Prompt con un'attivita' scelta (dai Risultati o da «cosa fare adesso»), i risultati gia'
/// scritti e, se `prepara`, il prompt preparato subito.
pub fn apri_con(ui: &Principale, attivita: &str, risultati: Option<String>, prepara: bool) {
    con(|p| p.richiesta = Some(Richiesta { attivita: attivita.to_string(), risultati, prepara }));
    ui.global::<Stato>().invoke_vai(s("prompt"));
}

fn esegui_richiesta(ui: &Principale) {
    let Some(r) = con(|p| p.richiesta.take()) else { return };
    let Some(i) = con(|p| p.attivita.iter().position(|a| testo_di(a, "id") == r.attivita)) else { return };
    scegli_attivita(ui, i as i32);
    let pr = ui.global::<StatoPrompt>();
    if let Some(id) = r.risultati {
        pr.set_risultati(s(&id));
    }
    if r.prepara {
        prepara_prompt(ui);
    }
}

fn parametro<'a>(a: &'a Value, nome: &str) -> Option<&'a Value> {
    a.get("params")?.as_array()?.iter().find(|p| testo_di(p, "name") == nome)
}

/// Sceglie un'attivita': si vedono solo i parametri che usa, con i loro valori predefiniti.
pub fn scegli_attivita(ui: &Principale, indice: i32) {
    let Some(a) = con(|p| p.attivita.get(indice.max(0) as usize).cloned()) else { return };
    let pr = ui.global::<StatoPrompt>();
    pr.set_scelta(indice);
    let risultati = match testo_di(&a, "findings").as_str() {
        "required" => 2,
        "optional" => 1,
        _ => 0,
    };
    pr.set_usa_risultati(risultati);
    pr.set_aiuto_risultati(s(&parametro(&a, "findings").map(|p| testo_di(p, "help")).unwrap_or_default()));
    // un risultato obbligatorio e il campo vuoto: quello aperto nei Risultati, se c'e'
    if risultati == 2 && pr.get_risultati().is_empty() {
        if let Some(id) = crate::viste::risultato_aperto() {
            pr.set_risultati(s(&id));
        }
    }
    let massimo = parametro(&a, "max_findings");
    pr.set_usa_massimo(massimo.is_some());
    pr.set_aiuto_massimo(s(&massimo.map(|p| testo_di(p, "help")).unwrap_or_default()));
    pr.set_massimo(s(&massimo.and_then(|p| numero(p, "default")).map(|n| n.to_string()).unwrap_or_default()));
    let gravita = parametro(&a, "severity");
    pr.set_usa_gravita(gravita.is_some());
    pr.set_aiuto_gravita(s(&gravita.map(|p| testo_di(p, "help")).unwrap_or_default()));
    let predefinita = gravita.map(|p| testo_di(p, "default")).unwrap_or_default();
    let del_progetto = gravita.is_some() && predefinita.is_empty();
    let mut voci: Vec<SharedString> = vec![];
    if del_progetto {
        voci.push(s(it_en("COME IL PROGETTO", "AS THE PROJECT")));
    }
    voci.extend(GRAVITA.iter().map(|g| s(&g.to_uppercase())));
    pr.set_voci_gravita(modello(voci));
    pr.set_gravita(if del_progetto { 0 } else { GRAVITA.iter().position(|g| *g == predefinita).unwrap_or(1) as i32 });
    con(|p| p.gravita_del_progetto = del_progetto);
    let domanda = parametro(&a, "question");
    pr.set_usa_domanda(domanda.is_some());
    pr.set_aiuto_domanda(s(&domanda.map(|p| testo_di(p, "help")).unwrap_or_default()));
    // il prompt mostrato era di un'altra attivita'
    pr.set_testo(s(""));
    pr.set_conteggio(s(""));
}

/// Prepara il prompt: `prompt.build` con l'attivita' scelta, il progetto scelto e i parametri che usa.
pub fn prepara_prompt(ui: &Principale) {
    let Some(p) = progetto_scelto() else { return };
    let pr = ui.global::<StatoPrompt>();
    let Some(a) = con(|x| x.attivita.get(pr.get_scelta().max(0) as usize).cloned()) else { return };
    if pr.get_costruendo() {
        return;
    }
    let mut parametri = Map::new();
    parametri.insert("activity".into(), json!(testo_di(&a, "id")));
    parametri.insert("project".into(), json!(testo_di(&p, "id")));
    let risultati = pr.get_risultati().trim().to_string();
    if pr.get_usa_risultati() > 0 && !risultati.is_empty() {
        parametri.insert("findings".into(), json!(risultati.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(",")));
    }
    let massimo = pr.get_massimo().trim().to_string();
    if pr.get_usa_massimo() && !massimo.is_empty() {
        // un numero va come numero; il resto com'e', e lo rifiuta tcv con il suo messaggio
        parametri.insert("max_findings".into(), massimo.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::from(massimo)));
    }
    if pr.get_usa_gravita() {
        let del_progetto = con(|x| x.gravita_del_progetto);
        let indice = pr.get_gravita().max(0) as usize;
        let scelta = if del_progetto { indice.checked_sub(1).map(|i| GRAVITA[i.min(4)]) } else { Some(GRAVITA[indice.min(4)]) };
        if let Some(g) = scelta {
            parametri.insert("severity".into(), json!(g));
        }
    }
    if pr.get_usa_domanda() {
        parametri.insert("question".into(), json!(pr.get_domanda().trim()));
    }
    pr.set_costruendo(true);
    let dove = cartella_progetti();
    let id_progetto = testo_di(&p, "id");
    in_fondo(ui, move || tcv::leggi(&[(comando("prepara_prompt"), Value::Object(parametri))], Some(&dove)), move |ui, esito| {
        let pr = ui.global::<StatoPrompt>();
        pr.set_costruendo(false);
        if progetto_scelto().map(|p| testo_di(&p, "id")).as_deref() != Some(id_progetto.as_str()) {
            return;   // nel frattempo e' stato scelto un altro progetto
        }
        match esito {
            Ok(v) => {
                let d = v.into_iter().next().and_then(|x| x.get("data").cloned()).unwrap_or(Value::Null);
                pr.set_testo(s(&testo_di(&d, "prompt")));
                pr.set_conteggio(s(&conteggio(&d)));
            }
            Err(e) => messaggio(ui, &e, true),
        }
    });
}

/// «12 risultati su 34 · 3922 caratteri» (i risultati solo per le attivita' che li usano).
pub fn conteggio(d: &Value) -> String {
    let caratteri = numero(d, "characters").unwrap_or(0);
    let car = if inglese() { format!("{caratteri} characters") } else { format!("{caratteri} caratteri") };
    let attivita = testo_di(d, "activity");
    if matches!(attivita.as_str(), "ci_setup") {
        return car;
    }
    let (Some(dentro), Some(tutti)) = (numero(d, "findings_included"), numero(d, "findings_matching")) else { return car };
    let risultati = match (inglese(), tutti) {
        (false, 0) => "nessun risultato corrisponde".to_string(),
        (true, 0) => "no matching findings".to_string(),
        (false, _) => format!("{dentro} risultat{} su {tutti} nel prompt", if dentro == 1 { "o" } else { "i" }),
        (true, _) => format!("{dentro} of {tutti} finding{} included", if tutti == 1 { "" } else { "s" }),
    };
    format!("{risultati} · {car}")
}

/// Il progetto o la lingua sono cambiati: il prompt mostrato non vale piu'; con la lingua anche le attivita'
/// (titoli e descrizioni sono nella lingua di tcv) si rileggono.
pub fn azzera(ui: &Principale, anche_le_attivita: bool) {
    let pr = ui.global::<StatoPrompt>();
    pr.set_testo(s(""));
    pr.set_conteggio(s(""));
    if anche_le_attivita {
        // si torna alla stessa attivita' quando le attivita' sono di nuovo lette
        let scelta = pr.get_scelta();
        let id = (scelta >= 0).then(|| con(|p| p.attivita.get(scelta as usize).map(|a| testo_di(a, "id")))).flatten();
        con(|p| {
            p.attivita.clear();
            if let (None, Some(id)) = (&p.richiesta, id) {
                p.richiesta = Some(Richiesta { attivita: id, risultati: None, prepara: false });
            }
        });
        pr.set_attivita(modello(vec![]));
        pr.set_scelta(-1);
    }
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn il_conteggio_dice_quanti_risultati_e_caratteri() {
        let d = json!({"activity": "fix", "characters": 3922, "findings_included": 10, "findings_matching": 34});
        assert_eq!(conteggio(&d), "10 risultati su 34 nel prompt · 3922 caratteri");
        let d = json!({"activity": "fix", "characters": 100, "findings_included": 0, "findings_matching": 0});
        assert_eq!(conteggio(&d), "nessun risultato corrisponde · 100 caratteri");
        assert_eq!(conteggio(&json!({"activity": "ci_setup", "characters": 5})), "5 caratteri");
    }
}
