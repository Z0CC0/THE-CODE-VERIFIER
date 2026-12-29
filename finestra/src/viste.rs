// LE VISTE: cosa chiede ogni bottone (sempre un comando di tcv, dalla tabella di `bottoni.rs`) e come
// la risposta diventa cio' che la finestra mostra. Nessuna decisione sui dati si prende qui: l'ordine
// dei progetti, i filtri, i verdetti, le correzioni li decide tcv; qui si scrivono in bella.
//
// REGOLE
//   - mai un comando (e mai il disco) sul filo della finestra: `in_fondo(ui, lavoro, poi)` per le letture,
//     `in_fondo_azione` per i comandi che scrivono; `poi` torna sul filo della finestra con la risposta;
//   - se un comando rifiuta, lo stato della finestra non cambia e il messaggio di tcv si vede in basso; gli altri
//     guasti (tcv che non parte, una risposta illeggibile) sono una frase per la persona (`tcv::Errore`);
//   - dopo ogni comando che cambia qualcosa, la vista si rilegge da tcv;
//   - un bottone che scrive non parte due volte: mentre il suo comando gira, il secondo clic non fa niente
//     (`prendi`), e la vista lo mostra spento.
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Map, Value};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::bottoni::comando;
use crate::lingua::{self, inglese, it_en};
use crate::tcv::{Attesa, Errore, Fermo, Tipo};
use crate::{consigli, documenti, guarda, prompt, tcv};
use crate::{Consiglio, Correzione, Esito, Gruppo, Passo, Peggiore, Principale, Progetto, Risultato, RigaCodice};
use crate::{Stato, StatoControlla, StatoCorrezioni, StatoImpostazioni, StatoLingua, StatoRisultati, StatoVerifica};

/// Cio' che la finestra ricorda tra un bottone e l'altro (vive sul filo della finestra).
#[derive(Default)]
pub struct Interno {
    /// `projects.read` di ogni progetto, nell'ordine di `projects.list` (dal piu' a rischio).
    progetti: Vec<Value>,
    /// L'id del progetto scelto.
    scelto: Option<String>,
    /// Gli id dei risultati nella lista, e i verdetti salvati (per id del risultato).
    risultati: Vec<String>,
    verdetti: HashMap<String, Value>,
    /// Il risultato aperto (quello scelto nella lista) e quello di cui la vista mostra il dettaglio: sono diversi
    /// mentre arriva il dettaglio di un altro; un verdetto va solo a quello mostrato, e solo quando sono uguali.
    aperto: Option<String>,
    mostrato: Option<String>,
    carica_dettaglio: bool,
    giudicando: bool,
    /// Le correzioni trovate: id e se e' scelta.
    correzioni: Vec<(String, bool)>,
    /// Quelle che accorciano il codice (`semplifica/...`): si scelgono una per una, mai con TUTTE.
    semplificazioni: HashSet<String>,
    /// I risultati a cui e' stato tolto il verdetto da questa finestra: uno messo da parte prima dell'ultimo controllo
    /// nel report e' ancora soppresso, ma nella lista di SI PUO' SEMPLIFICARE torna subito.
    rimessi: HashSet<String>,
    /// Il posto nella lista di quello appena messo da parte (o rimesso): si apre chi prende il suo posto.
    posto: Option<usize>,
    /// Di quale progetto sono la lista dei risultati e le correzioni mostrate.
    risultati_di: Option<String>,
    correzioni_di: Option<String>,
    /// Comandi lanciati dalla finestra e non ancora tornati, la verifica compresa (mentre ce ne sono, non si
    /// guardano i file).
    occupati: usize,
    /// L'impronta dei file di stato che corrisponde a cio' che la finestra mostra (guarda.rs).
    base: Option<guarda::Impronte>,
    /// I bottoni che scrivono con il loro comando in corso ("cartella", "impostazioni").
    in_volo: HashSet<&'static str>,
    /// Per scartare le risposte vecchie: ogni lettura nuova alza il numero.
    giro: u64,
    /// Quando e' cominciata la verifica del progetto in corso.
    inizio: Option<Instant>,
    /// Dove stanno i riepiloghi di tutti i progetti (summary_pdf, summary_txt dell'ultimo projects.verify).
    pub riepilogo: Option<Value>,
    /// I passi di «cosa fare adesso» mostrati in Controlla (vista esperta).
    consigli: Vec<consigli::Passo>,
    /// Il gruppo (bucket di findings.list) di ogni problema nella lista.
    gruppi_dei_risultati: Vec<(String, String)>,
    /// I tre problemi peggiori del progetto scelto (summary.read, top): i loro id.
    peggiori: Vec<String>,
    /// Per scartare un riassunto vecchio.
    giro_riassunto: u64,
    /// Il file delle preferenze della persona (da preferences.read): se cambia dal terminale, si rilegge.
    file_preferenze: Option<PathBuf>,
}

thread_local! {
    static I: RefCell<Interno> = RefCell::new(Interno::default());
}

/// Chiesto FERMA: la verifica non comincia il progetto successivo...
static FERMA: AtomicBool = AtomicBool::new(false);
/// ...e il comando del progetto in corso si ferma subito (con i programmi che ha lanciato: tcv.rs, Job Object).
static FERMO_VERIFICA: Mutex<Option<Fermo>> = Mutex::new(None);
/// PROVE: `--esperta on|off` decide la vista esperta senza toccare le preferenze della persona.
static ESPERTA_FORZATA: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

pub fn forza_esperta(v: bool) {
    *ESPERTA_FORZATA.lock().unwrap() = Some(v);
}

fn esperta_forzata() -> Option<bool> {
    *ESPERTA_FORZATA.lock().unwrap()
}
/// Una firma in calcolo (su un filo a parte: un progetto in una cartella di rete puo' rispondere piano).
static FIRMA_IN_CORSO: AtomicBool = AtomicBool::new(false);

pub fn con<R>(f: impl FnOnce(&mut Interno) -> R) -> R {
    I.with(|i| f(&mut i.borrow_mut()))
}

pub fn s(v: &str) -> SharedString {
    SharedString::from(v)
}

pub fn modello<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(v)))
}

/// Un lavoro lontano dalla finestra (una lettura); `poi` torna sul filo della finestra con il suo esito. La base
/// dei file guardati non cambia: cio' che e' cambiato nel frattempo si vede al giro di guardia dopo.
pub fn in_fondo<T: Send + 'static>(ui: &Principale, lavoro: impl FnOnce() -> T + Send + 'static, poi: impl FnOnce(&Principale, T) + Send + 'static) {
    con(|i| i.occupati += 1);
    let debole = ui.as_weak();
    std::thread::spawn(move || {
        let esito = lavoro();
        let _ = debole.upgrade_in_event_loop(move |ui| {
            con(|i| i.occupati -= 1);
            poi(&ui, esito);
        });
    });
}

/// Un comando che scrive: come `in_fondo`, e le impronte dei file guardati prima e dopo di lui aggiornano la base
/// (`guarda::adotta`): le sue scritture non fanno rileggere, una modifica dal terminale arrivata nel frattempo si'.
pub fn in_fondo_azione<T: Send + 'static>(ui: &Principale, lavoro: impl FnOnce() -> T + Send + 'static, poi: impl FnOnce(&Principale, T) + Send + 'static) {
    let file = file_guardati();
    in_fondo(ui, move || {
        let prima = guarda::impronte(&file);
        let esito = lavoro();
        (esito, prima, guarda::impronte(&file))
    }, move |ui, (esito, prima, dopo)| {
        con(|i| if let Some(b) = i.base.as_mut() { guarda::adotta(b, &prima, &dopo) });
        poi(ui, esito);
    });
}

/// Un bottone che scrive comincia il suo comando: false se ce n'e' gia' uno in corso (il secondo clic non fa niente).
fn prendi(ui: &Principale, chi: &'static str) -> bool {
    let preso = con(|i| i.in_volo.insert(chi));
    if preso {
        segna_in_volo(ui);
    }
    preso
}

fn lascia(ui: &Principale, chi: &'static str) {
    con(|i| i.in_volo.remove(chi));
    segna_in_volo(ui);
}

fn segna_in_volo(ui: &Principale) {
    let (cartella, impostazioni) = con(|i| (i.in_volo.contains("cartella"), i.in_volo.contains("impostazioni")));
    ui.global::<StatoControlla>().set_aggiungendo(cartella);
    ui.global::<StatoImpostazioni>().set_lavora(impostazioni);
}

pub fn messaggio(ui: &Principale, testo: &str, errore: bool) {
    let st = ui.global::<Stato>();
    st.set_messaggio(s(testo));
    st.set_messaggio_errore(errore);
}

/// Un comando andato male, in basso: cosa e' successo, cosa fare e il dettaglio. Fermato da chi usa la finestra:
/// non e' un errore. TCV che non parte proprio: lo dicono Controlla e il menu (`mostra_guasto`).
pub fn errore(ui: &Principale, e: &Errore) {
    match e.tipo {
        Tipo::Fermato => messaggio(ui, &e.frase, false),
        _ if e.non_parte() => mostra_guasto(ui, Some(e)),
        _ => messaggio(ui, &e.to_string(), true),
    }
}

/// TCV non parte (Python o il repository non sono dove li cerca la finestra, manca una libreria), o i progetti non
/// si leggono: al posto dei progetti, Controlla dice cosa e' successo, cosa fare e il dettaglio; in fondo al menu la
/// frase breve. None: tcv ha risposto.
pub fn mostra_guasto(ui: &Principale, e: Option<&Errore>) {
    let st = ui.global::<Stato>();
    match e {
        Some(e) => {
            st.set_guasto(s(&e.frase));
            st.set_guasto_fare(s(&e.fare));
            st.set_guasto_dettaglio(s(&e.dettaglio));
        }
        None if !st.get_guasto().is_empty() => {
            st.set_guasto(s(""));
            st.set_guasto_fare(s(""));
            st.set_guasto_dettaglio(s(""));
        }
        None => {}
    }
}

// ---------------------------------------------------------------- dove stanno i dati

/// Dove i comandi dei progetti lasciano i loro eventi: la cartella dei progetti seguiti (se non c'e'
/// ancora, la cartella provvisoria del sistema). Guarda il disco: si chiama nel lavoro in fondo, mai sul filo della
/// finestra (un disco di rete staccato la bloccherebbe).
pub fn cartella_progetti() -> PathBuf {
    tcv::cartella_neutra()
}

pub fn testo_di(v: &Value, chiave: &str) -> String {
    match v.get(chiave) {
        Some(Value::String(t)) => t.clone(),
        Some(Value::Null) | None => String::new(),
        Some(altro) => altro.to_string(),
    }
}

pub fn progetto_scelto() -> Option<Value> {
    con(|i| {
        let id = i.scelto.clone()?;
        i.progetti.iter().find(|p| p.get("id").and_then(Value::as_str) == Some(id.as_str())).cloned()
    })
}

/// La cartella dei dati di un progetto (report, storico, verdetti): `dati` di `projects.read`.
fn dati_di(p: &Value) -> PathBuf {
    let d = testo_di(p, "data_folder");
    PathBuf::from(if d.is_empty() { testo_di(p, "path") } else { d })
}

/// La cartella del progetto (i suoi file, `.tcv.toml`).
fn percorso_di(p: &Value) -> PathBuf {
    PathBuf::from(testo_di(p, "path"))
}

/// I file la cui firma dice se rileggere: l'elenco dei progetti, i file di stato di ognuno, e del
/// progetto scelto anche `.tcv.toml` e l'hook Git.
fn file_guardati() -> Vec<PathBuf> {
    let mut file = vec![guarda::cartella_progetti().join("progetti.json")];
    con(|i| {
        for p in &i.progetti {
            file.extend(guarda::di(&dati_di(p)));
        }
    });
    if let Some(p) = progetto_scelto() {
        let percorso = percorso_di(&p);
        file.push(percorso.join(".tcv.toml"));
        file.push(percorso.join(".git").join("hooks").join("pre-commit"));
    }
    if let Some(f) = con(|i| i.file_preferenze.clone()) {
        file.push(f);   // la lingua cambiata dal terminale (preferences.change)
    }
    file
}

// ---------------------------------------------------------------- scritture in bella

pub fn numero(v: &Value, chiave: &str) -> Option<i64> {
    v.get(chiave).and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f.round() as i64)))
}

fn conto(v: &Value, chiave: &str) -> String {
    numero(v, chiave).map(|n| n.to_string()).unwrap_or_else(|| "—".into())
}

/// Una data di tcv (UTC, ISO) nell'ora di questo computer: «24/12 11:28», con l'anno se non e' quello di
/// adesso («14/03/2025 10:00»); in inglese «Dec 24 11:28».
pub fn quando(iso: &str) -> String {
    use chrono::Datelike;
    match chrono::DateTime::parse_from_rfc3339(iso) {
        Ok(t) => lingua::data(&t.with_timezone(&chrono::Local), chrono::Local::now().year()),
        Err(_) => iso.chars().take(16).collect::<String>().replace('T', " "),
    }
}

/// I comandi del tracciato dell'andamento, largo 90 e alto 22 (0 in basso, 100 in alto).
pub fn tracciato(valori: &[Value]) -> String {
    let punti: Vec<f64> = valori.iter().filter_map(Value::as_f64).collect();
    if punti.len() < 2 {
        return String::new();
    }
    let passo = 90.0 / (punti.len() - 1) as f64;
    let mut fuori = String::new();
    for (i, v) in punti.iter().enumerate() {
        let y = (22.0 - v.clamp(0.0, 100.0) * 22.0 / 100.0).clamp(1.0, 21.0);
        fuori.push_str(&format!("{}{:.1} {:.1} ", if i == 0 { "M" } else { "L" }, i as f64 * passo, y));
    }
    fuori.trim_end().to_string()
}

fn progetto(p: &Value) -> Progetto {
    let cambio = numero(p, "security_change");
    let verificato = testo_di(p, "checked");
    let illeggibile = p.get("report_unreadable") == Some(&Value::Bool(true));
    let quanto_vale = testo_di(p, "security_state");
    Progetto {
        id: s(&testo_di(p, "id")),
        nome: s(&testo_di(p, "name")),
        sorgente: s(&lingua::percorso(&testo_di(p, "source"))),
        sicurezza: numero(p, "security").unwrap_or(-1) as i32,
        parziale: quanto_vale == "partial",
        non_valutabile: quanto_vale == "none",
        difetti: numero(p, "defects").unwrap_or(-1) as i32,
        gravi: s(&conto(p, "serious")),
        // i problemi che contano, come nella scheda di Controlla (summary.read active); tutti gli attivi sono «active»
        attivi: s(&conto(p, "counted")),
        nuovi: s(&conto(p, "new")),
        da_rivedere: s(&conto(p, "pending_review")),
        correggibili: numero(p, "fixable").unwrap_or(0) as i32,
        verificato: s(&if illeggibile {
            it_en("report illeggibile", "report unreadable").to_string()
        } else if verificato.is_empty() {
            it_en("mai", "never").to_string()
        } else {
            quando(&verificato)
        }),
        copertura: s(&testo_di(p, "coverage")),
        andamento: s(&tracciato(p.get("trend").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]))),
        cambio: s(&match cambio { Some(c) if c > 0 => format!("+{c}"), Some(c) if c < 0 => c.to_string(), _ => String::new() }),
        peggiora: cambio.is_some_and(|c| c < 0),
        clone: testo_di(p, "source").starts_with("github:"),
        ha_report: p.get(REPORT_C_E) == Some(&Value::Bool(true)),   // guardato su disco da rileggi, in fondo
        ha_pdf: !testo_di(p, "report_pdf").is_empty(),
        ha_txt: !testo_di(p, "report_txt").is_empty(),
        illeggibile,
    }
}

/// Dove `rileggi` segna, in ogni progetto letto, se il suo report c'e' davvero sul disco (lo guarda nel lavoro in
/// fondo: mai il disco sul filo della finestra).
const REPORT_C_E: &str = "_report_c_e";

/// Una riga sola, per le liste.
fn su_una_riga(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------- i progetti

/// Rilegge i progetti: `projects.list` (l'ordine, dal piu' a rischio) e `projects.read` di ognuno; nello
/// stesso `tcv run` anche `preferences.read` (la lingua scelta dalla persona, che puo' cambiare dal terminale).
///
/// L'impronta dei file guardati si prende prima dei comandi e diventa la base: un file cambiato mentre si legge
/// (un verdetto tolto dal terminale) resta diverso dalla base, e il giro di guardia dopo rilegge di nuovo.
pub fn rileggi(ui: &Principale) {
    let st = ui.global::<Stato>();
    st.set_caricando(true);
    let file = file_guardati();
    in_fondo(ui, move || {
        let prima = guarda::impronte(&file);
        let dove = cartella_progetti();
        let letto = (|| -> Result<(Vec<Value>, Value), Errore> {
            let lista = tcv::leggi(&[(comando("rileggi"), json!({})), (comando("leggi_preferenze"), json!({}))], Some(&dove))?;
            let preferenze = lista.get(1).and_then(|r| r.get("data")).cloned().unwrap_or(Value::Null);
            let ids: Vec<String> = lista.first().and_then(|r| r.get("data")).and_then(Value::as_array)
                .map(|v| v.iter().filter_map(|p| p.get("id").and_then(Value::as_str).map(str::to_string)).collect())
                .unwrap_or_default();
            if ids.is_empty() {
                return Ok((vec![], preferenze));
            }
            let righe: Vec<(&str, Value)> = ids.iter().map(|id| (comando("dettagli"), json!({"project": id}))).collect();
            let mut progetti: Vec<Value> = tcv::leggi(&righe, Some(&dove))?.into_iter().filter_map(|r| r.get("data").cloned()).collect();
            // il disco qui, non sul filo della finestra: il report di ogni progetto c'e' davvero?
            for p in progetti.iter_mut() {
                let report = testo_di(p, "report");
                let c_e = !report.is_empty() && std::path::Path::new(&report).is_file();
                if let Some(o) = p.as_object_mut() {
                    o.insert(REPORT_C_E.into(), Value::Bool(c_e));
                }
            }
            Ok((progetti, preferenze))
        })();
        (letto, prima)
    }, |ui, (esito, prima)| {
        let st = ui.global::<Stato>();
        st.set_caricando(false);
        con(|i| i.base = Some(prima));
        match esito {
            Ok((progetti, preferenze)) => {
                mostra_guasto(ui, None);
                // prima la lingua: se cambia, i testi scritti qui sotto sono gia' nella lingua nuova
                if !applica_preferenze(ui, &preferenze) {
                    mostra_progetti(ui, progetti);
                    leggi_riepilogo(ui);
                    prompt::dati_cambiati(ui);
                }
            }
            // senza progetti mostrati, Controlla dice perche' non si leggono (non «nessun progetto ancora»)
            Err(e) if e.tipo != Tipo::Fermato && con(|i| i.progetti.is_empty()) => mostra_guasto(ui, Some(&e)),
            Err(e) => errore(ui, &e),
        }
    });
}

/// C'e' gia' il riepilogo di tutti i progetti (il PDF)? Lo guarda in fondo, non sul filo della finestra.
fn leggi_riepilogo(ui: &Principale) {
    let pdf = documenti::riepilogo("pdf");
    in_fondo(ui, move || pdf.is_file(), |ui, c_e| ui.global::<Stato>().set_riepilogo_pdf(c_e));
}

/// Dove sta, nella lista nuova, il progetto che stava a `indice` nella vecchia (per id): -1 se non c'e' piu'.
/// Serve alle cose che puntano a una riga mentre la lista si riordina (la domanda «Togliere X dall'elenco?»).
pub fn stesso_progetto(vecchi: &[Value], nuovi: &[Value], indice: i32) -> i32 {
    let Some(id) = usize::try_from(indice).ok().and_then(|n| vecchi.get(n)).map(|p| testo_di(p, "id")) else { return -1 };
    nuovi.iter().position(|p| testo_di(p, "id") == id).map(|n| n as i32).unwrap_or(-1)
}

fn mostra_progetti(ui: &Principale, progetti: Vec<Value>) {
    let st = ui.global::<Stato>();
    let righe: Vec<Progetto> = progetti.iter().map(progetto).collect();
    st.set_nomi(modello(progetti.iter().map(|p| s(&testo_di(p, "name"))).collect()));
    // la tendina di Controlla: i progetti e, in fondo, la cartella da aggiungere
    let mut voci: Vec<SharedString> = progetti.iter().map(|p| s(&testo_di(p, "name"))).collect();
    voci.push(s(it_en("Aggiungi una cartella…", "Add a folder…")));
    ui.global::<StatoControlla>().set_voci(modello(voci));
    let calcolati = consigli::calcola(&progetti, chrono::Utc::now());
    let passi: Vec<Consiglio> = calcolati.iter().map(|c| Consiglio {
        titolo: s(&c.titolo), dettaglio: s(&c.dettaglio), bottone: s(&c.bottone), azione: s(c.azione), comando: s(&c.comando),
    }).collect();
    con(|i| i.consigli = calcolati);
    st.set_consigli(modello(passi));
    // il progetto scelto resta lo stesso (per id); se non c'e' piu', il piu' a rischio
    let scelto = con(|i| i.scelto.clone());
    let indice = scelto.as_ref().and_then(|id| progetti.iter().position(|p| p.get("id").and_then(Value::as_str) == Some(id)))
        .or(if progetti.is_empty() { None } else { Some(0) });
    // la domanda «Togliere X dall'elenco?» aperta resta sullo stesso progetto anche se la lista si riordina
    let im = ui.global::<StatoImpostazioni>();
    if im.get_da_togliere() >= 0 {
        im.set_da_togliere(con(|i| stesso_progetto(&i.progetti, &progetti, im.get_da_togliere())));
    }
    con(|i| {
        i.progetti = progetti.clone();
        i.scelto = indice.map(|n| testo_di(&progetti[n], "id"));
    });
    st.set_progetti(modello(righe));
    st.set_scelto(indice.map(|n| n as i32).unwrap_or(-1));
    let v = ui.global::<StatoVerifica>();
    if v.get_progetto() < 0 || v.get_progetto() as usize >= progetti.len() {
        v.set_progetto(indice.map(|n| n as i32).unwrap_or(0));
    }
    // un altro progetto scelto di quello di prima: le sue viste si rileggono; se no il suo riassunto (i numeri
    // possono essere cambiati: una verifica, un verdetto dal terminale)
    if indice.map(|n| testo_di(&progetti[n], "id")) != scelto {
        progetto_cambiato(ui);
    } else {
        leggi_riassunto(ui);
    }
}

// ---------------------------------------------------------------- Controlla: il riassunto

/// Il progetto scelto in parole semplici: `summary.read project=<id>`.
pub fn leggi_riassunto(ui: &Principale) {
    let Some(p) = progetto_scelto() else {
        ui.global::<StatoControlla>().set_letto(false);
        return;
    };
    let c = ui.global::<StatoControlla>();
    c.set_caricando(true);
    let id_progetto = testo_di(&p, "id");
    let chiesto = id_progetto.clone();
    let giro = con(|i| { i.giro_riassunto += 1; i.giro_riassunto });
    in_fondo(ui, move || tcv::leggi(&[(comando("leggi_riassunto"), json!({"project": chiesto}))], Some(&cartella_progetti())), move |ui, esito| {
        if con(|i| i.giro_riassunto != giro) {
            return;
        }
        let c = ui.global::<StatoControlla>();
        c.set_caricando(false);
        if con(|i| i.scelto.as_deref() != Some(id_progetto.as_str())) {
            return;
        }
        match esito {
            Ok(v) => mostra_riassunto(ui, v.first().and_then(|x| x.get("data")).unwrap_or(&Value::Null)),
            Err(e) => errore(ui, &e),
        }
    });
}

pub(crate) fn mostra_riassunto(ui: &Principale, d: &Value) {
    let c = ui.global::<StatoControlla>();
    c.set_stato(s(&testo_di(d, "state")));
    c.set_frase(s(&lingua::accenti(&testo_di(d, "verdict"))));
    c.set_dettaglio(s(&lingua::accenti(&testo_di(d, "detail"))));
    // le frasi che la vista semplice deve dire: chi non conta, controllo vecchio o incompleto, report messo da parte
    let note: Vec<SharedString> = d.get("notes").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str)
        .map(|n| s(&lingua::percorso(&lingua::accenti(n)))).collect()).unwrap_or_default();
    c.set_note(modello(note));
    c.set_scomposizione(s(&scomposizione(d)));
    let semplifica = d.get("simplify").cloned().unwrap_or(Value::Null);
    c.set_semplifica(s(&riga_semplifica(numero(&semplifica, "count").unwrap_or(0), numero(&semplifica, "lines").unwrap_or(0), inglese())));
    c.set_semplifica_aiuto(s(&lingua::accenti(&testo_di(&semplifica, "hint"))));
    // quanti si vedono solo con la vista esperta: quelli da semplificare hanno gia' la loro riga e il loro gruppo
    let non_contati = d.get("not_counted").cloned().unwrap_or(Value::Null);
    c.set_non_contati((numero(&non_contati, "total").unwrap_or(0) - numero(&non_contati, "simplify").unwrap_or(0)).max(0) as i32);
    c.set_errore(s(&errore_del_controllo(ui, &testo_di(d, "id"))));
    let gruppi: Vec<Gruppo> = d.get("buckets").and_then(Value::as_array).map(|v| v.iter().map(|b| Gruppo {
        chiave: s(&testo_di(b, "key")),
        nome: s(&testo_di(b, "label")),
        aiuto: s(&lingua::accenti(&testo_di(b, "hint"))),
        numero: numero(b, "count").unwrap_or(0) as i32,
        gravi: numero(b, "serious").unwrap_or(0) as i32,
    }).collect()).unwrap_or_default();
    c.set_gruppi(modello(gruppi));
    let primi = d.get("top").and_then(Value::as_array).cloned().unwrap_or_default();
    let peggiori: Vec<Peggiore> = primi.iter().map(|t| Peggiore {
        id: s(&testo_di(t, "id")),
        titolo: s(&lingua::accenti(&su_una_riga(&testo_di(t, "title")))),
        dove: s(&dove_e_posti(&testo_di(t, "where"), numero(t, "places").unwrap_or(1))),
        gravita: s(&testo_di(t, "severity")),
    }).collect();
    con(|i| i.peggiori = primi.iter().map(|t| testo_di(t, "id")).collect());
    c.set_peggiori(modello(peggiori));
    c.set_attivi(numero(d, "active").unwrap_or(0) as i32);
    c.set_tutti_attivi(numero(d, "all_active").unwrap_or(0) as i32);
    c.set_sistemabili(numero(d, "fixable").unwrap_or(0) as i32);
    c.set_letto(true);
}

/// La riga di Controlla sotto i quattro numeri: quanti punti si possono semplificare e quante righe si risparmiano
/// (summary.read simplify). "" se non ce ne sono, o se tcv e' di una versione che non lo dice.
fn riga_semplifica(punti: i64, righe: i64, en: bool) -> String {
    if punti <= 0 {
        return String::new();
    }
    let mut t = match (punti, en) {
        (1, false) => "1 punto si può semplificare".to_string(),
        (1, true) => "1 spot can be simplified".to_string(),
        (n, false) => format!("{n} punti si possono semplificare"),
        (n, true) => format!("{n} spots can be simplified"),
    };
    match (righe, en) {
        (r, _) if r <= 0 => {}
        (1, false) => t.push_str(": 1 riga in meno"),
        (1, true) => t.push_str(": 1 fewer line"),
        (r, false) => t.push_str(&format!(": {r} righe in meno")),
        (r, true) => t.push_str(&format!(": {r} fewer lines")),
    }
    t
}

/// Per la vista esperta, che mostra tutti gli attivi: quanti contano e perche' gli altri no (summary.read
/// not_counted). «322 risultati attivi: 230 contano · 81 informativi · 11 nel codice mai usato»; "" se contano tutti.
fn scomposizione(d: &Value) -> String {
    let nc = d.get("not_counted").cloned().unwrap_or(Value::Null);
    if numero(&nc, "total").unwrap_or(0) == 0 {
        return String::new();
    }
    let en = inglese();
    let (tutti, contano) = (numero(d, "all_active").unwrap_or(0), numero(d, "active").unwrap_or(0));
    let mut parti = vec![if en { format!("{tutti} active findings: {contano} count") } else { format!("{tutti} risultati attivi: {contano} contano") }];
    for chiave in ["info", "simplify", "tests", "examples", "unused", "false_positive"] {
        let n = numero(&nc, chiave).unwrap_or(0);
        if n == 0 {
            continue;
        }
        parti.push(match (chiave, en) {
            ("info", false) => format!("{n} {}", if n == 1 { "informativo" } else { "informativi" }),
            ("info", true) => format!("{n} informational"),
            ("simplify", false) => format!("{n} da semplificare"),
            ("simplify", true) => format!("{n} to simplify"),
            ("tests", false) => format!("{n} nei collaudi"),
            ("tests", true) => format!("{n} in tests"),
            ("examples", false) => format!("{n} negli esempi"),
            ("examples", true) => format!("{n} in examples"),
            ("unused", false) => format!("{n} nel codice mai usato"),
            ("unused", true) => format!("{n} in code that is never used"),
            (_, false) => format!("{n} {}", if n == 1 { "falso allarme" } else { "falsi allarmi" }),
            (_, true) => format!("{n} false alarm{}", if n == 1 { "" } else { "s" }),
        });
    }
    parti.join(" · ")
}

/// Se l'ultimo controllo di questo progetto (in questa finestra) non e' riuscito: il perche', con le parole di
/// tcv e senza «errore:» davanti (la scheda lo dice gia' col titolo). "" se e' riuscito o non c'e' stato.
fn errore_del_controllo(ui: &Principale, id: &str) -> String {
    let esiti: Vec<Esito> = ui.global::<StatoVerifica>().get_esiti().iter().collect();
    match esiti.iter().rev().find(|e| e.id.as_str() == id) {
        Some(e) if e.tipo == 2 => {
            let t = e.testo.as_str();
            let t = t.strip_prefix("errore: ").or_else(|| t.strip_prefix("error: ")).unwrap_or(t);
            lingua::percorso(&lingua::accenti(t))
        }
        _ => String::new(),
    }
}

/// Dove sta uno dei peggiori: «engine/api.py:750», e se lo stesso problema e' in piu' posti «… + altri 2».
fn dove_e_posti(dove: &str, posti: i64) -> String {
    match (posti, inglese()) {
        (p, _) if p <= 1 => dove.to_string(),
        (2, false) => format!("{dove} + un altro"),
        (2, true) => format!("{dove} + 1 more"),
        (p, false) => format!("{dove} + altri {}", p - 1),
        (p, true) => format!("{dove} + {} more", p - 1),
    }
}

/// I Problemi con un gruppo scelto: "" tutti, "gravi", la chiave di un gruppo di summary.read, o "simplify".
pub fn vedi_problemi(ui: &Principale, gruppo: &str, aperto: Option<String>) {
    let r = ui.global::<StatoRisultati>();
    r.set_filtro(match gruppo { "gravi" => 1, "security" => 2, "bugs" => 3, "deps" => 4, "complexity" => 5, "simplify" => SEMPLIFICA, _ => 0 });
    r.set_da_parte(false);
    r.set_stato(0);
    r.set_gravita(0);
    r.set_da_rivedere(false);
    r.set_nuovi(false);
    con(|i| { i.risultati_di = None; i.aperto = aperto; });
    ui.global::<Stato>().invoke_vai(s("problemi"));
}

/// Uno dei tre problemi peggiori: i Problemi con quello aperto.
pub fn apri_peggiore(ui: &Principale, indice: i32) {
    let Some(id) = con(|i| i.peggiori.get(indice.max(0) as usize).cloned()) else { return };
    vedi_problemi(ui, "", Some(id));
}

/// CORREZIONI AUTOMATICHE: le correzioni del progetto, cercate subito.
pub fn apri_correzioni(ui: &Principale) {
    ui.global::<Stato>().invoke_vai(s("correzioni"));
    if !ui.global::<StatoCorrezioni>().get_cercate() && !ui.global::<StatoCorrezioni>().get_caricando() {
        cerca_correzioni(ui);
    }
}

/// «Aggiungi una cartella…» in fondo alla tendina: `projects.add source=<...>`, e il progetto nuovo e'
/// quello scelto.
///
/// Un percorso sbagliato: il dialogo resta aperto con il rifiuto di tcv dentro (non dietro il velo).
pub fn aggiungi_cartella(ui: &Principale) {
    let c = ui.global::<StatoControlla>();
    let sorgente = c.get_cartella().trim().to_string();
    if sorgente.is_empty() || !prendi(ui, "cartella") {
        return;
    }
    c.set_errore_cartella(s(""));
    let mut parametri = json!({"source": sorgente});
    if c.get_non_fidato() {
        parametri["untrusted"] = Value::Bool(true);
    }
    in_fondo_azione(ui, move || tcv::esegui(comando("aggiungi_progetto"), parametri, Some(&cartella_progetti())), |ui, esito| {
        lascia(ui, "cartella");
        let c = ui.global::<StatoControlla>();
        match esito {
            Ok(r) => {
                c.set_chiede_cartella(false);
                c.set_cartella(s(""));
                c.set_non_fidato(false);
                let nuovo = r.get("data").map(|d| testo_di(d, "id")).filter(|x| !x.is_empty());
                if nuovo.is_some() {
                    con(|i| i.scelto = nuovo);
                }
                messaggio(ui, &testo_di(&r, "text"), false);
                rileggi(ui);
            }
            Err(e) => {
                c.set_errore_cartella(s(&e.to_string()));
                if e.non_parte() {
                    mostra_guasto(ui, Some(&e));
                }
            }
        }
    });
}

/// Sceglie un progetto per le viste di un progetto.
pub fn scegli(ui: &Principale, indice: i32) {
    let id = con(|i| i.progetti.get(indice.max(0) as usize).map(|p| testo_di(p, "id")));
    if id.is_none() {
        return;
    }
    let cambiato = con(|i| {
        let c = i.scelto != id;
        i.scelto = id.clone();
        c
    });
    ui.global::<Stato>().set_scelto(indice);
    ui.global::<StatoVerifica>().set_progetto(indice);
    if cambiato {
        progetto_cambiato(ui);
    }
}

fn progetto_cambiato(ui: &Principale) {
    ui.global::<StatoControlla>().set_letto(false);
    con(|i| i.peggiori.clear());
    leggi_riassunto(ui);
    let r = ui.global::<StatoRisultati>();
    r.set_risultati(modello(vec![]));
    r.set_dettaglio(false);
    r.set_scelto(-1);
    r.set_conteggio(s(""));
    r.set_s_c_e(false);
    r.set_r_c_e(false);
    r.set_da_parte(false);
    r.set_messi_da_parte(0);
    r.set_chiede_togli(false);
    prompt::azzera(ui, false);
    let c = ui.global::<StatoCorrezioni>();
    c.set_correzioni(modello(vec![]));
    c.set_note(modello(vec![]));
    c.set_cercate(false);
    c.set_esito(s(""));
    c.set_scelte(0);
    ui.global::<StatoImpostazioni>().set_letto(false);
    con(|i| {
        i.risultati.clear();
        i.aperto = None;
        i.mostrato = None;
        i.carica_dettaglio = false;
        i.correzioni.clear();
        i.rimessi.clear();
        i.posto = None;
        i.risultati_di = None;
        i.correzioni_di = None;
    });
    vista_mostrata(ui, &ui.global::<Stato>().get_vista());
}

/// Una vista e' comparsa: si legge cio' che le serve e che non ha gia'.
pub fn vista_mostrata(ui: &Principale, vista: &str) {
    let scelto = con(|i| i.scelto.clone());
    match vista {
        "problemi" if scelto.is_some() && con(|i| i.risultati_di != scelto) => leggi_risultati(ui),
        "impostazioni" if scelto.is_some() && ui.global::<Stato>().get_esperta() => leggi_impostazioni(ui),
        "prompt" => prompt::elenco_prompt(ui),
        _ => {}
    }
}

/// L'id del problema aperto nei Problemi, se ce n'e' uno.
pub fn risultato_aperto() -> Option<String> {
    con(|i| i.aperto.clone())
}

/// Un passo di «cosa fare adesso»: porta alla vista giusta, sul progetto giusto, con cio' che serve gia' fatto.
pub fn segui_consiglio(ui: &Principale, indice: i32) {
    let Some(c) = con(|i| i.consigli.get(indice.max(0) as usize).cloned()) else { return };
    if let Some(id) = &c.progetto {
        if let Some(n) = con(|i| i.progetti.iter().position(|p| testo_di(p, "id") == *id)) {
            scegli(ui, n as i32);
        }
    }
    let st = ui.global::<Stato>();
    match c.azione {
        // i problemi gravi (findings.list severity=high: la gravita' minima)
        "gravi" => vedi_problemi(ui, "gravi", None),
        "correzioni" => apri_correzioni(ui),
        "rivedi" => prompt::apri_con(ui, "review", Some(String::new()), &[]),
        "verifica" => {
            let v = ui.global::<StatoVerifica>();
            if !v.get_in_corso() {
                v.set_modo(if c.progetto.is_some() { 1 } else { 0 });
                verifica(ui);
            }
            st.invoke_vai(s("controlla"));
        }
        // il comando e' gia' negli appunti (lo copia la vista)
        "strumenti" => messaggio(ui, &format!("{} {}", it_en("copiato negli appunti; incollalo in un terminale:", "copied to the clipboard; paste it in a terminal:"), c.comando), false),
        _ => {}
    }
}

// ---------------------------------------------------------------- la verifica

pub fn verifica(ui: &Principale) {
    let v = ui.global::<StatoVerifica>();
    if v.get_in_corso() {
        return;
    }
    let tutti: Vec<(String, String)> = con(|i| i.progetti.iter().map(|p| (testo_di(p, "id"), testo_di(p, "name"))).collect());
    let scelti: Vec<(String, String)> = if v.get_modo() == 0 {
        tutti
    } else {
        tutti.get(v.get_progetto().max(0) as usize).cloned().into_iter().collect()
    };
    if scelti.is_empty() {
        return;
    }
    // un progetto solo si controlla davvero (CONTROLLA e' una richiesta esplicita); tutti saltano gli invariati,
    // se non si chiede anche quelli
    let tutto = v.get_tutto() || v.get_modo() == 1;
    FERMA.store(false, Ordering::SeqCst);
    // la verifica conta fra i comandi in corso: intanto non si guardano i file (rilegge lei, dopo ogni progetto)
    con(|i| i.occupati += 1);
    v.set_in_corso(true);
    v.set_fermando(false);
    v.set_finita(false);
    v.set_fermata(false);
    v.set_fine_tutti(scelti.len() > 1);
    v.set_fine_id(s(&scelti[0].0));
    v.set_fine_nome(s(&scelti[0].1));
    v.set_fine_testo(s(""));
    v.set_fatti(0);
    v.set_totali(scelti.len() as i32);
    v.set_esiti(modello(vec![]));
    v.set_tempo(s("0:00"));
    let debole = ui.as_weak();
    std::thread::spawn(move || {
        let dove = cartella_progetti();
        let totali = scelti.len();
        for (n, (id, nome)) in scelti.into_iter().enumerate() {
            // FERMA ferma anche il comando in corso: ognuno ha il suo segnale
            let fermo = Fermo::nuovo();
            *FERMO_VERIFICA.lock().unwrap() = Some(fermo.clone());
            if FERMA.load(Ordering::SeqCst) {
                break;
            }
            let corrente = nome.clone();
            let _ = debole.upgrade_in_event_loop(move |ui| {
                ui.global::<StatoVerifica>().set_corrente(s(&corrente));
                con(|i| i.inizio = Some(Instant::now()));
            });
            let partito = Instant::now();
            let mut parametri = json!({"project": id});
            if tutto {
                parametri["all"] = Value::Bool(true);
            }
            // senza tempo massimo (un progetto grande dura anche mezz'ora): lo ferma FERMA
            let attesa = Attesa { massimo: None, fermo, generale: false };
            let esito = tcv::esegui_con(comando("verifica"), parametri, Some(&dove), &attesa);
            let secondi = partito.elapsed().as_secs();
            let (testo, tipo) = match &esito {
                Ok(r) => esito_verifica(r),
                // fermato a meta': tcv scrive i suoi file tutti insieme alla fine, quindi il progetto resta com'era
                Err(e) if e.tipo == Tipo::Fermato => (it_en("fermato: il progetto resta com'era prima", "stopped: the project stays as it was").to_string(), 1),
                Err(e) => (e.per_la_persona(), 2),
            };
            // dove tcv ha scritto il riepilogo di tutti i progetti (summary_pdf, summary_txt)
            let riepilogo = esito.as_ref().ok().and_then(|r| r.get("data")).filter(|d| d.get("summary_pdf").is_some()).cloned();
            let fatto = Esito { id: s(&id), nome: s(&nome), testo: s(&testo), tipo, tempo: s(&format!("{}:{:02}", secondi / 60, secondi % 60)) };
            let ultimo = n + 1 == totali;
            let _ = debole.upgrade_in_event_loop(move |ui| {
                if riepilogo.is_some() {
                    con(|i| i.riepilogo = riepilogo);
                }
                let v = ui.global::<StatoVerifica>();
                let mut esiti: Vec<Esito> = v.get_esiti().iter().collect();
                esiti.push(fatto);
                v.set_esiti(modello(esiti));
                v.set_fatti(n as i32 + 1);
                if !ultimo {
                    rileggi(&ui);   // i numeri nuovi si vedono subito
                }
            });
        }
        *FERMO_VERIFICA.lock().unwrap() = None;
        let _ = debole.upgrade_in_event_loop(|ui| {
            con(|i| i.occupati -= 1);
            let v = ui.global::<StatoVerifica>();
            v.set_in_corso(false);
            v.set_fermando(false);
            v.set_corrente(s(""));
            con(|i| i.inizio = None);
            // la scheda «controllo finito»: con un progetto i suoi numeri, con tutti quanti fatti e come
            let esiti: Vec<Esito> = v.get_esiti().iter().collect();
            v.set_fermata(v.get_fatti() < v.get_totali());
            if v.get_fine_tutti() {
                let conta = |t: i32| esiti.iter().filter(|e| e.tipo == t).count();
                v.set_fine_testo(s(&if inglese() {
                    format!("checked {} · unchanged {} · errors {}", conta(0), conta(1), conta(2))
                } else {
                    format!("controllati {} · invariati {} · errori {}", conta(0), conta(1), conta(2))
                }));
            } else if let Some(e) = esiti.first() {
                v.set_fine_testo(e.testo.clone());
            }
            v.set_finita(!esiti.is_empty());
            rileggi(&ui);
            let scelto = con(|i| i.scelto.clone());
            con(|i| i.risultati_di = None);
            if scelto.is_some() {
                vista_mostrata(&ui, &ui.global::<Stato>().get_vista());
            }
        });
    });
}

/// Il riassunto di `projects.verify` per un progetto: testo e tipo (0 fatto, 1 invariato, 2 errore).
fn esito_verifica(r: &Value) -> (String, i32) {
    let dati = r.get("data").cloned().unwrap_or(Value::Null);
    if let Some(p) = dati.get("projects").and_then(Value::as_array).and_then(|v| v.first()) {
        let errore = testo_di(p, "error");
        if !errore.is_empty() {
            return (format!("{}{errore}", it_en("errore: ", "error: ")), 2);
        }
        // le stesse parole della barra e della tabella: i due voti su 100, e quanto vale quello di sicurezza
        let sicurezza = match testo_di(p, "security_state").as_str() {
            "none" => it_en("sicurezza non valutabile", "security cannot be rated").to_string(),
            "partial" => format!("{} {}/100 {}", it_en("voto sicurezza", "security score"), conto(p, "security"), it_en("(parziale)", "(partial)")),
            _ => format!("{} {}/100", it_en("voto sicurezza", "security score"), conto(p, "security")),
        };
        return (format!("{sicurezza} · {} {}/100", it_en("voto codice", "code score"), conto(p, "defects")), 0);
    }
    if dati.get("unchanged").and_then(Value::as_array).is_some_and(|v| !v.is_empty()) {
        return (it_en("invariato: nessun cambiamento dall'ultimo controllo", "unchanged: nothing changed since the last check").into(), 1);
    }
    (testo_di(r, "text"), 0)
}

/// FERMA: la verifica si ferma subito, anche a meta' del progetto in corso (tcv e i programmi che ha lanciato si
/// chiudono), e i successivi non cominciano.
pub fn ferma(ui: &Principale) {
    FERMA.store(true, Ordering::SeqCst);
    if let Some(f) = FERMO_VERIFICA.lock().unwrap().as_ref() {
        f.ferma();
    }
    ui.global::<StatoVerifica>().set_fermando(true);
}

/// Dopo quanti secondi di attesa la finestra offre di smettere di aspettare.
const ATTESA_LUNGA: u64 = 4;

/// Ogni secondo: da quanto la verifica lavora sul progetto in corso, e da quanto la finestra aspetta un comando
/// (oltre qualche secondo compare «smetti di aspettare»).
pub fn tempo(ui: &Principale) {
    if let Some(t) = con(|i| i.inizio) {
        let secondi = t.elapsed().as_secs();
        ui.global::<StatoVerifica>().set_tempo(s(&format!("{}:{:02}", secondi / 60, secondi % 60)));
    }
    let attesa = tcv::in_attesa_da().map(|d| d.as_secs()).filter(|s| *s >= ATTESA_LUNGA).unwrap_or(0);
    let st = ui.global::<Stato>();
    if st.get_attesa() != attesa as i32 {
        st.set_attesa(attesa as i32);
    }
}

/// «Smetti di aspettare»: ferma i comandi in corso (non la verifica, che ha FERMA). Lo stato resta com'era.
pub fn smetti_di_aspettare(ui: &Principale) {
    if tcv::ferma_attese() > 0 {
        ui.global::<Stato>().set_attesa(0);
    }
}

// ---------------------------------------------------------------- i risultati

const STATI: [&str; 3] = ["active", "suppressed", "all"];
const GRAVITA: [&str; 4] = ["critical", "high", "medium", "low"];

/// I gruppi dei Problemi (dopo «tutti» e «gravi»), con le chiavi di summary.read.
const GRUPPI: [&str; 4] = ["security", "bugs", "deps", "complexity"];

/// Il filtro SI PUO' SEMPLIFICARE, l'ultimo: non sono errori, quindi non passa da «quelli che contano» ne' dalla gravita'.
const SEMPLIFICA: i32 = 6;

/// I parametri di `findings.list` per i filtri scelti. Nella vista semplice solo i problemi che contano (gli stessi
/// numeri di Controlla); nella vista esperta anche attivi/soppressi/tutti, la gravita', da rivedere e nuovi.
pub fn filtri_risultati(filtro: i32, esperta: bool, stato: i32, gravita: i32, da_rivedere: bool, nuovi: bool) -> Map<String, Value> {
    let mut filtri = Map::new();
    if filtro == SEMPLIFICA {
        // tutti, anche i soppressi: quelli tolti con NON MI SERVE si guardano e si rimettono (`da_semplificare`)
        filtri.insert("bucket".into(), json!("simplify"));
        filtri.insert("status".into(), json!("all"));
        if esperta && nuovi {
            filtri.insert("new".into(), json!(true));
        }
        return filtri;
    }
    if esperta {
        filtri.insert("status".into(), json!(STATI[stato.clamp(0, 2) as usize]));
        // GRAVI e i gruppi sono i numeri della scheda e dei consigli: la loro lista ha quei problemi, non di piu'
        if filtro >= 1 && stato == 0 {
            filtri.insert("counted".into(), json!(true));
        }
        if da_rivedere {
            filtri.insert("pending_review".into(), json!(true));
        }
        if nuovi {
            filtri.insert("new".into(), json!(true));
        }
    } else {
        filtri.insert("counted".into(), json!(true));
    }
    if esperta && gravita > 0 {
        filtri.insert("severity".into(), json!(GRAVITA[(gravita - 1).clamp(0, 3) as usize]));
    } else if filtro == 1 {
        filtri.insert("severity".into(), json!("high"));
    }
    if (2..=5).contains(&filtro) {
        filtri.insert("bucket".into(), json!(GRUPPI[(filtro - 2) as usize]));
    }
    filtri
}

/// La lista dei problemi con i filtri scelti (`findings.list`) e i verdetti salvati (`verdicts.list`),
/// nello stesso `tcv run`.
pub fn leggi_risultati(ui: &Principale) {
    let Some(p) = progetto_scelto() else { return };
    let r = ui.global::<StatoRisultati>();
    let filtri = filtri_risultati(r.get_filtro(), ui.global::<Stato>().get_esperta(), r.get_stato(), r.get_gravita(), r.get_da_rivedere(), r.get_nuovi());
    r.set_caricando(true);
    let dati = dati_di(&p);
    let id_progetto = testo_di(&p, "id");
    let giro = con(|i| { i.giro += 1; i.giro });
    in_fondo(ui, move || tcv::leggi(&[(comando("leggi_risultati"), Value::Object(filtri)), (comando("leggi_verdetti"), json!({}))], Some(&dati)),
        move |ui, esito| {
            if con(|i| i.giro != giro || i.scelto.as_deref() != Some(id_progetto.as_str())) {
                return;   // nel frattempo e' cambiato qualcosa: questa risposta e' vecchia
            }
            let r = ui.global::<StatoRisultati>();
            r.set_caricando(false);
            match esito {
                Ok(v) => mostra_risultati(ui, &v, id_progetto),
                Err(e) if r.get_filtro() == SEMPLIFICA && gruppo_sconosciuto(&e) => mostra_risultati(ui, &[], id_progetto),
                Err(e) => errore(ui, &e),
            }
        });
}

/// Un tcv di una versione prima non conosce il gruppo `simplify` e rifiuta il parametro `bucket`: per la finestra non e'
/// un guasto, vuol dire che non c'e' niente da semplificare.
fn gruppo_sconosciuto(e: &Errore) -> bool {
    e.tipo == Tipo::Rifiuto && e.frase.contains("bucket") && e.frase.contains("simplify")
}

/// I risultati di SI PUO' SEMPLIFICARE divisi in due, dal risparmio piu' grande: quelli da fare, e quelli messi da parte
/// con NON MI SERVE (il loro verdetto salvato e' `false_positive`). Un soppresso per un altro motivo (una regola
/// spenta) non sta in nessuno dei due; uno a cui si e' appena tolto il verdetto torna fra quelli da fare.
fn da_semplificare(lista: &[Value], verdetti: &HashMap<String, Value>, rimessi: &HashSet<String>) -> (Vec<Value>, Vec<Value>) {
    let (mut da_fare, mut messi) = (vec![], vec![]);
    for f in lista {
        let id = testo_di(f, "id");
        if verdetti.get(&id).is_some_and(|v| testo_di(v, "verdict") == "false_positive") {
            messi.push(f.clone());
        } else if testo_di(f, "status") != "suppressed" || rimessi.contains(&id) {
            da_fare.push(f.clone());
        }
    }
    for v in [&mut da_fare, &mut messi] {
        v.sort_by_key(|f| -numero(f, "saved").unwrap_or(0));
    }
    (da_fare, messi)
}

/// Quanti sono nella lista: problemi, o punti da semplificare (che problemi non sono).
fn quanti_nella_lista(n: usize, semplifica: bool, en: bool) -> String {
    match (semplifica, en) {
        (false, false) => format!("{n} problem{}", if n == 1 { "a" } else { "i" }),
        (false, true) => format!("{n} problem{}", if n == 1 { "" } else { "s" }),
        (true, false) => format!("{n} punt{}", if n == 1 { "o" } else { "i" }),
        (true, true) => format!("{n} spot{}", if n == 1 { "" } else { "s" }),
    }
}

pub(crate) fn mostra_risultati(ui: &Principale, risposte: &[Value], id_progetto: String) {
    let mut lista = risposte.first().and_then(|x| x.get("data")).and_then(Value::as_array).cloned().unwrap_or_default();
    let verdetti: HashMap<String, Value> = risposte.get(1).and_then(|x| x.get("data")).and_then(Value::as_array)
        .map(|v| v.iter().map(|x| (testo_di(x, "id"), x.clone())).collect()).unwrap_or_default();
    let r = ui.global::<StatoRisultati>();
    let semplifica = r.get_filtro() == SEMPLIFICA;
    let mut posto = 0;   // chi si apre se quello aperto non c'e' piu': il piu' urgente
    if semplifica {
        let (da_fare, messi) = con(|i| da_semplificare(&lista, &verdetti, &i.rimessi));
        r.set_messi_da_parte(messi.len() as i32);
        if messi.is_empty() {
            r.set_da_parte(false);
        }
        lista = if r.get_da_parte() { messi } else { da_fare };
        posto = con(|i| i.posto.take()).unwrap_or(0).min(lista.len().saturating_sub(1));
    }
    let righe: Vec<Risultato> = lista.iter().map(|f| {
        let id = testo_di(f, "id");
        let titolo = Some(testo_di(f, "title")).filter(|t| !t.is_empty()).unwrap_or_else(|| testo_di(f, "message"));
        Risultato {
            id: s(&id),
            nome: s(&testo_di(f, "name")),
            titolo: s(&lingua::accenti(&su_una_riga(&titolo))),
            dove: s(&testo_di(f, "where")),
            regola: s(testo_di(f, "name").split_whitespace().next().unwrap_or("")),
            gravita: s(&testo_di(f, "severity")),
            categoria: s(&testo_di(f, "category")),
            messaggio: s(&su_una_riga(&testo_di(f, "message"))),
            nuovo: testo_di(f, "baseline") == "new",
            soppresso: testo_di(f, "status") == "suppressed",
            verdetto: s(&verdetti.get(&id).map(|v| testo_di(v, "verdict")).unwrap_or_default()),
            in_meno: numero(f, "saved").unwrap_or(0) as i32,
        }
    }).collect();
    let ids: Vec<String> = lista.iter().map(|f| testo_di(f, "id")).collect();
    let aperto = con(|i| i.aperto.clone());
    let indice = aperto.as_ref().and_then(|a| ids.iter().position(|x| x == a));
    r.set_conteggio(s(&quanti_nella_lista(ids.len(), semplifica, inglese())));
    // il gruppo di ogni problema, per il dettaglio (Sicurezza, Errori nel codice...): i nomi sono quelli di summary.read
    con(|i| i.gruppi_dei_risultati = lista.iter().map(|f| (testo_di(f, "id"), testo_di(f, "bucket"))).collect());
    r.set_risultati(modello(righe));
    con(|i| {
        i.risultati = ids.clone();
        i.verdetti = verdetti;
        i.risultati_di = Some(id_progetto);
    });
    match indice {
        Some(n) => {
            r.set_scelto(n as i32);
            apri_risultato(ui, n as i32);
        }
        None if !ids.is_empty() => apri_risultato(ui, posto as i32),   // il piu' urgente, aperto subito
        None => {
            r.set_scelto(-1);
            r.set_dettaglio(false);
            r.set_chiede_togli(false);
            con(|i| { i.aperto = None; i.mostrato = None; i.carica_dettaglio = false; });
            segna_lavora(ui);
        }
    }
}

/// I bottoni del verdetto sono spenti mentre arriva il dettaglio di un altro problema o mentre si salva un verdetto.
fn segna_lavora(ui: &Principale) {
    let lavora = con(|i| i.carica_dettaglio || i.giudicando);
    ui.global::<StatoRisultati>().set_lavora(lavora);
}

/// Il problema a cui va un verdetto: quello di cui la vista mostra il dettaglio, e solo se e' quello scelto e non
/// sta arrivando il dettaglio di un altro (cosi' il verdetto e il motivo scritto vanno al problema che si vede).
pub fn bersaglio_del_verdetto(aperto: Option<&str>, mostrato: Option<&str>, carica_dettaglio: bool) -> Option<String> {
    match (aperto, mostrato) {
        (Some(a), Some(m)) if a == m && !carica_dettaglio => Some(m.to_string()),
        _ => None,
    }
}

/// Apre un risultato della lista: `findings.read` (codice attorno, note, percorso dei dati) e, nello stesso
/// `tcv run`, `findings.explain` (lo stesso risultato a parole: cos'e', perche' e' un problema, come si corregge).
pub fn apri_risultato(ui: &Principale, indice: i32) {
    let Some(p) = progetto_scelto() else { return };
    let Some(id) = con(|i| i.risultati.get(indice.max(0) as usize).cloned()) else { return };
    let cambiato = con(|i| {
        let c = i.aperto.as_deref() != Some(id.as_str());
        i.aperto = Some(id.clone());
        if i.mostrato.as_deref() != Some(id.as_str()) {
            i.carica_dettaglio = true;   // i verdetti aspettano il dettaglio di questo
        }
        c
    });
    let r = ui.global::<StatoRisultati>();
    r.set_scelto(indice);
    if cambiato {
        r.set_chiede_togli(false);   // la domanda era sul problema di prima
    }
    segna_lavora(ui);
    let dati = dati_di(&p);
    let chiesto = id.clone();
    in_fondo(ui, move || tcv::leggi(&[(comando("apri_risultato"), json!({"finding": chiesto})),
                                      (comando("spiega_risultato"), json!({"finding": chiesto}))], Some(&dati)),
        move |ui, esito| {
            if con(|i| i.aperto.as_deref() != Some(id.as_str())) {
                return;
            }
            match esito {
                Ok(v) => {
                    if let Some(f) = v.first().and_then(|x| x.get("data")) {
                        mostra_spiegazione(ui, v.get(1).and_then(|x| x.get("data")));
                        // il motivo scritto e' del problema mostrato: si rimette solo se ne arriva un altro
                        let nuovo = con(|i| i.mostrato.as_deref() != Some(id.as_str()));
                        mostra_risultato(ui, f, cambiato || nuovo);
                        con(|i| i.mostrato = Some(id.clone()));
                    }
                }
                Err(e) => errore(ui, &e),
            }
            con(|i| i.carica_dettaglio = false);
            segna_lavora(ui);
        });
}

/// Le parti della spiegazione di `findings.explain` (il suo testo, diviso dai titoli delle sezioni). Il
/// codice e il percorso dei dati la vista li mostra gia' a modo suo; «da sapere» sta nelle note.
#[derive(Debug, Default, PartialEq)]
pub struct Spiegazione {
    pub titolo: String,
    pub cosa: String,
    pub perche: String,
    pub come: String,
    pub sbagliato: String,
    pub corretto: String,
}

/// I titoli delle sezioni di `findings.explain` (src/tcv/spiega.py), in italiano e in inglese, e dove vanno:
/// 1 cos'e', 2 perche', 3 come, 4 esempio sbagliato, 5 esempio corretto, 0 non si mostra qui.
const SEZIONI: [(&str, &str, usize); 8] = [
    ("Cosa succede", "What happens", 1),
    ("Perche' e' un problema", "Why it is a problem", 2),
    ("Come correggerlo", "How to fix it", 3),
    ("Esempio sbagliato", "Wrong example", 4),
    ("Esempio corretto", "Correct example", 5),
    ("Il codice", "The code", 0),
    ("Il percorso dei dati", "The data path", 0),
    ("Da sapere", "Good to know", 0),
];

pub fn spiegazione(testo: &str) -> Spiegazione {
    let mut parti: [Vec<&str>; 6] = Default::default();
    let mut righe = testo.lines();
    let titolo = righe.next().unwrap_or("").trim().to_string();
    let mut dove: Option<usize> = None;   // prima del primo titolo: la riga di riassunto, che la vista ha gia'
    for riga in righe {
        if let Some((_, _, n)) = SEZIONI.iter().find(|(it, en, _)| riga.trim() == *it || riga.trim() == *en) {
            dove = Some(*n);
            continue;
        }
        if riga.starts_with("La pagina della regola: ") || riga.starts_with("The rule page: ") {
            dove = None;
            continue;
        }
        if let Some(n) = dove.filter(|n| *n > 0) {
            parti[n].push(riga);
        }
    }
    let unisci = |n: usize| -> String {
        let r: Vec<&str> = parti[n].iter().map(|x| if n >= 4 { x.strip_prefix("    ").unwrap_or(x) } else { x.trim_end() }).collect();
        r.join("\n").trim_matches('\n').trim_end().to_string()
    };
    Spiegazione { titolo, cosa: unisci(1), perche: unisci(2), come: unisci(3), sbagliato: unisci(4), corretto: unisci(5) }
}

/// `findings.explain`: le parti del testo, ma «cos'e'» e' `meaning` (un testo di TCV nella lingua scelta) e il
/// messaggio dello strumento, spesso in inglese, va a parte (`tool_message`, solo nella vista esperta). I testi
/// da leggere prendono gli accenti giusti; gli esempi di codice restano come sono.
pub(crate) fn mostra_spiegazione(ui: &Principale, dati: Option<&Value>) {
    let r = ui.global::<StatoRisultati>();
    let testo = dati.map(|d| testo_di(d, "text"));
    let sp = testo.as_deref().map(spiegazione).unwrap_or_default();
    let significa = dati.map(|d| testo_di(d, "meaning")).filter(|t| !t.is_empty()).unwrap_or_else(|| sp.cosa.clone());
    r.set_s_titolo(s(&lingua::accenti(&sp.titolo)));
    r.set_s_cosa(s(&lingua::accenti(&significa)));
    r.set_s_perche(s(&lingua::accenti(&sp.perche)));
    r.set_s_come(s(&lingua::accenti(&sp.come)));
    r.set_s_sbagliato(s(&lingua::visibile(&sp.sbagliato)));
    r.set_s_corretto(s(&lingua::visibile(&sp.corretto)));
    r.set_s_strumento(s(&dati.map(|d| testo_di(d, "tool_message")).unwrap_or_default()));
    let sp = Spiegazione { cosa: significa, ..sp };
    r.set_s_c_e(!(sp.cosa.is_empty() && sp.perche.is_empty() && sp.come.is_empty()));
}

/// CHIEDI A CLAUDE sul problema aperto: la vista Prompt con la richiesta scelta (explain, fix_one, review, simplify), il
/// problema gia' scritto e il prompt fatto.
pub fn chiedi_a_claude(ui: &Principale, richiesta: &str) {
    let Some(id) = risultato_aperto() else { return };
    prompt::apri_con(ui, richiesta, Some(id), &[]);
}

/// Il codice di una proposta, riga per riga, coi numeri del file a partire da `prima_riga`.
fn righe_di_codice(testo: &str, prima_riga: i64) -> Vec<RigaCodice> {
    testo.trim_end_matches('\n').split('\n').zip(prima_riga..).map(|(t, n)| RigaCodice {
        n: s(&n.to_string()),
        testo: s(&lingua::visibile(&t.trim_end_matches('\r').replace('\t', "    "))),
        segnata: false,
    }).collect()
}

/// SI PUO' SEMPLIFICARE: la proposta di un risultato (findings.read, `rewrite`): il codice com'e' e come diventa, quante
/// righe si risparmiano, quanto ci si puo' fidare e gli altri posti uguali. Senza proposta il dettaglio e' quello di sempre.
fn mostra_proposta(ui: &Principale, proposta: Option<&Value>) {
    let r = ui.global::<StatoRisultati>();
    let Some(p) = proposta.filter(|p| p.is_object()) else {
        r.set_r_c_e(false);
        return;
    };
    let inizio = numero(p, "start").unwrap_or(1);
    r.set_r_in_meno(numero(p, "saved").unwrap_or(0) as i32);
    r.set_r_livello(s(&testo_di(p, "level")));
    r.set_r_rischio(s(&lingua::accenti(&testo_di(p, "risk"))));
    r.set_r_prima(modello(righe_di_codice(&testo_di(p, "before"), inizio)));
    // null: un'idea senza il codice pronto. Un testo vuoto invece vuol dire che quelle righe spariscono
    let dopo = p.get("after").and_then(Value::as_str).map(|t| righe_di_codice(t, inizio)).unwrap_or_default();
    r.set_r_dopo(modello(dopo));
    let posti: Vec<SharedString> = p.get("places").and_then(Value::as_array).map(|v| v.iter().skip(1).filter_map(|x| {
        Some(s(&format!("{}:{}", x.get(0)?.as_str()?, x.get(1)?.as_i64()?)))
    }).collect()).unwrap_or_default();
    r.set_r_posti(modello(posti));
    r.set_r_c_e(true);
}

pub(crate) fn mostra_risultato(ui: &Principale, f: &Value, nuovo: bool) {
    let r = ui.global::<StatoRisultati>();
    mostra_proposta(ui, f.get("rewrite"));
    let riga = numero(f, "line");
    let percorso = testo_di(f, "path");
    r.set_d_nome(s(&testo_di(f, "name")));
    r.set_d_gravita(s(&testo_di(f, "severity")));
    r.set_d_categoria(s(&testo_di(f, "category")));
    let id_f = testo_di(f, "id");
    let gruppo = con(|i| i.gruppi_dei_risultati.iter().find(|(x, _)| *x == id_f).map(|(_, g)| g.clone())).unwrap_or_default();
    let nome_gruppo = ui.global::<StatoControlla>().get_gruppi().iter().find(|g| g.chiave == gruppo.as_str()).map(|g| g.nome.to_string()).unwrap_or_default();
    r.set_d_gruppo(s(&nome_gruppo));
    let titolo = r.get_risultati().iter().find(|x| x.id == id_f.as_str()).map(|x| x.titolo.to_string()).unwrap_or_default();
    r.set_d_titolo(s(&titolo));
    r.set_d_messaggio(s(&testo_di(f, "message")));
    r.set_d_strumento(s(&format!("{}/{}", testo_di(f, "tool"), testo_di(f, "rule_id"))));
    r.set_d_dove(s(&if percorso.is_empty() { it_en("(nessun file)", "(no file)").to_string() } else { format!("{percorso}{}", riga.map(|n| format!(":{n}")).unwrap_or_default()) }));
    // le altre cose che il risultato sa, in una riga
    let mut altro = vec![];
    let pacchetto = testo_di(f, "package");
    if !pacchetto.is_empty() {
        let mut t = format!("{} {pacchetto} {}", it_en("pacchetto", "package"), testo_di(f, "version"));
        let corretto = testo_di(f, "fixed_in");
        if !corretto.is_empty() {
            t.push_str(&format!(" → {} {corretto}", it_en("corretto in", "fixed in")));
        }
        altro.push(t.trim().to_string());
    }
    // le chiavi scritte per intero: il collaudo delle chiavi (collaudi_chiavi.rs) le trova solo cosi'
    for (lista, prima) in [(f.get("cwe"), ""), (f.get("aliases"), ""), (f.get("also_reported_by"), it_en("anche da: ", "also from: "))] {
        if let Some(v) = lista.and_then(Value::as_array).filter(|v| !v.is_empty()) {
            altro.push(format!("{prima}{}", v.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")));
        }
    }
    if f.get("in_test") == Some(&Value::Bool(true)) {
        altro.push(it_en("nel codice dei test (non conta nei punteggi)", "in test code (does not count in the scores)").into());
    }
    let originale = testo_di(f, "original_severity");
    if !originale.is_empty() {
        altro.push(format!("{} {originale}", it_en("gravità di partenza", "original severity")));
    }
    r.set_d_altro(s(&altro.join(" · ")));
    let note: Vec<String> = f.get("notes").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    r.set_d_note(s(&note.join("\n")));
    let codice: Vec<RigaCodice> = f.get("snippet").and_then(Value::as_array).map(|v| v.iter().filter_map(|x| {
        let n = x.get(0)?.as_i64()?;
        // i caratteri di controllo e di direzione (trojan source) si vedono, non girano la riga
        let t = lingua::visibile(&x.get(1)?.as_str()?.replace('\t', "    "));
        Some(RigaCodice { n: s(&n.to_string()), testo: s(&t), segnata: Some(n) == riga })
    }).collect()).unwrap_or_default();
    r.set_codice(modello(codice));
    let passi: Vec<Passo> = f.get("trace").and_then(Value::as_array).map(|v| v.iter().map(|x| {
        let dove = format!("{}:{}", x.get(0).and_then(Value::as_str).unwrap_or(""), x.get(1).map(|n| n.to_string()).unwrap_or_default());
        Passo { dove: s(&dove), testo: s(&su_una_riga(x.get(2).and_then(Value::as_str).unwrap_or(""))) }
    }).collect()).unwrap_or_default();
    r.set_passi(modello(passi));
    let id = testo_di(f, "id");
    let verdetto = con(|i| i.verdetti.get(&id).cloned());
    match verdetto {
        Some(v) => {
            r.set_verdetto(s(&testo_di(&v, "verdict")));
            r.set_verdetto_motivo(s(&testo_di(&v, "reason")));
            // verdicts.list non da' la data del verdetto (solo id, nome, verdetto, revisore, motivo): solo chi l'ha dato
            r.set_verdetto_chi(s(&testo_di(&v, "reviewer")));
            if nuovo {
                r.set_motivo(s(&testo_di(&v, "reason")));
            }
        }
        None => {
            r.set_verdetto(s(""));
            r.set_verdetto_motivo(s(""));
            r.set_verdetto_chi(s(""));
            if nuovo {
                r.set_motivo(s(""));
            }
        }
    }
    r.set_dettaglio(true);
}

/// Il verdetto sul risultato aperto: `verdicts.add`. Il motivo lo controlla tcv.
///
/// Va al problema di cui si vede il dettaglio (`bersaglio_del_verdetto`), mai a uno il cui dettaglio sta
/// arrivando; un secondo clic mentre si salva non fa niente. Dopo, si rileggono la lista e i numeri dei progetti
/// (da rivedere), e il prompt si rifa'.
pub fn giudica(ui: &Principale, verdetto: &str) {
    let motivo = ui.global::<StatoRisultati>().get_motivo().to_string();
    salva_verdetto(ui, "giudica", verdetto, motivo, None);
}

/// NON MI SERVE su un punto da semplificare: un verdetto `false_positive` col motivo scritto da noi, e il punto passa fra
/// quelli messi da parte. Si torna indietro con RIMETTILO NELLA LISTA (`togli_verdetto`).
pub fn non_mi_serve(ui: &Principale) {
    let motivo = it_en("Non mi serve: semplificazione messa da parte dalla finestra", "I don't need it: simplification set aside from the window");
    let detto = it_en("Messo da parte: lo ritrovi in MESSI DA PARTE, da dove puoi rimetterlo.", "Set aside: you find it under SET ASIDE, where you can put it back.");
    salva_verdetto(ui, "non_mi_serve", "false_positive", motivo.to_string(), Some(detto));
}

/// `bottone`: chi l'ha chiesto (la tabella BUTTONS dice il comando); `detto`: la frase in basso quando riesce, al
/// posto di quella di tcv.
fn salva_verdetto(ui: &Principale, bottone: &'static str, verdetto: &str, motivo: String, detto: Option<&'static str>) {
    let Some(p) = progetto_scelto() else { return };
    let Some(id) = con(|i| bersaglio_del_verdetto(i.aperto.as_deref(), i.mostrato.as_deref(), i.carica_dettaglio)
        .filter(|_| !i.giudicando)) else { return };
    con(|i| { i.giudicando = true; i.posto = i.risultati.iter().position(|x| *x == id); });
    segna_lavora(ui);
    let parametri = json!({"finding": id, "verdict": verdetto, "reason": motivo});
    let dati = dati_di(&p);
    in_fondo_azione(ui, move || tcv::esegui(comando(bottone), parametri, Some(&dati)), move |ui, esito| {
        con(|i| i.giudicando = false);
        segna_lavora(ui);
        let fatto = esito.is_ok();
        dopo_un_azione(ui, esito);
        if let Some(t) = detto.filter(|_| fatto) {
            messaggio(ui, t, false);
        }
        leggi_risultati(ui);
        if fatto {
            rileggi(ui);
        }
    });
}

/// RIMETTILO NELLA LISTA: toglie il «non mi serve» (senza chiedere: NON MI SERVE lo rimette da parte).
pub fn rimetti(ui: &Principale) {
    cancella_verdetto(ui, "rimetti", Some(it_en("Rimesso fra i punti da semplificare.", "Back among the spots to simplify.")));
}

/// Toglie il verdetto del risultato aperto: `verdicts.delete` (non si puo' annullare: la finestra ha
/// chiesto prima).
pub fn togli_verdetto(ui: &Principale) {
    cancella_verdetto(ui, "togli_verdetto", None);
}

fn cancella_verdetto(ui: &Principale, bottone: &'static str, detto: Option<&'static str>) {
    let Some(p) = progetto_scelto() else { return };
    let Some(id) = con(|i| bersaglio_del_verdetto(i.aperto.as_deref(), i.mostrato.as_deref(), i.carica_dettaglio)
        .filter(|_| !i.giudicando)) else { return };
    con(|i| { i.giudicando = true; i.posto = i.risultati.iter().position(|x| *x == id); });
    segna_lavora(ui);
    let dati = dati_di(&p);
    let tolto = id.clone();
    in_fondo_azione(ui, move || tcv::esegui(comando(bottone), json!({"verdict": id}), Some(&dati)), move |ui, esito| {
        con(|i| i.giudicando = false);
        segna_lavora(ui);
        let fatto = esito.is_ok();
        dopo_un_azione(ui, esito);
        if let Some(t) = detto.filter(|_| fatto) {
            messaggio(ui, t, false);
        }
        if fatto {
            con(|i| i.rimessi.insert(tolto));
            ui.global::<StatoRisultati>().set_motivo(s(""));
        }
        leggi_risultati(ui);
        if fatto {
            rileggi(ui);
        }
    });
}

/// L'esito di un'azione in basso: il testo di tcv, o il suo rifiuto.
fn dopo_un_azione(ui: &Principale, esito: Result<Value, Errore>) {
    match esito {
        Ok(r) => messaggio(ui, &testo_di(&r, "text"), false),
        Err(e) => errore(ui, &e),
    }
}

// ---------------------------------------------------------------- le correzioni

/// Cerca le correzioni del progetto scelto: `fixes.list` (interroga GitHub e Docker Hub).
pub fn cerca_correzioni(ui: &Principale) {
    let Some(p) = progetto_scelto() else { return };
    let c = ui.global::<StatoCorrezioni>();
    c.set_caricando(true);
    c.set_esito(s(""));
    let percorso = percorso_di(&p);
    let id_progetto = testo_di(&p, "id");
    let parametri = parametri_correzioni(&p, json!({}));
    // fixes.list chiede a GitHub e a Docker Hub: aspetta piu' delle altre letture
    in_fondo(ui, move || tcv::leggi_con(&[(comando("cerca_correzioni"), parametri)], Some(&percorso), &Attesa::lettura().per(tcv::TEMPO_RETE)), move |ui, esito| {
        let c = ui.global::<StatoCorrezioni>();
        c.set_caricando(false);
        if con(|i| i.scelto.as_deref() != Some(id_progetto.as_str())) {
            return;
        }
        match esito {
            Ok(v) => {
                let risposta = v.into_iter().next().unwrap_or(Value::Null);
                let lista = risposta.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
                // chi accorcia il codice non corregge un problema: si propone, ma lo sceglie la persona
                let semplificazioni: HashSet<String> = lista.iter().filter(|x| e_una_semplificazione(&testo_di(x, "rule"))).map(|x| testo_di(x, "id")).collect();
                let righe: Vec<Correzione> = lista.iter().map(|x| {
                    let riga = numero(x, "line").unwrap_or(0);
                    Correzione {
                        id: s(&testo_di(x, "id")),
                        dove: s(&if riga > 0 { format!("{}:{riga}", testo_di(x, "file")) } else { testo_di(x, "file") }),
                        regola: s(&testo_di(x, "rule")),
                        tipo: s(etichetta_correzione(tipo_di_correzione(&testo_di(x, "file"), &testo_di(x, "rule")))),
                        prima: s(&lingua::visibile(testo_di(x, "before").trim())),
                        dopo: s(&lingua::visibile(testo_di(x, "after").trim())),
                        scelta: !semplificazioni.contains(&testo_di(x, "id")),
                    }
                }).collect();
                let tipi: Vec<&str> = lista.iter().map(|x| tipo_di_correzione(&testo_di(x, "file"), &testo_di(x, "rule"))).collect();
                c.set_trovate(s(&correzioni_trovate(&tipi, ui.global::<StatoControlla>().get_sistemabili() as usize)));
                let note: Vec<SharedString> = testo_di(&risposta, "text").lines()
                    .filter_map(|r| ["non corretto: ", "not fixed: "].iter().find_map(|p| r.strip_prefix(p))).map(s).collect();
                con(|i| {
                    i.correzioni = righe.iter().map(|x| (x.id.to_string(), x.scelta)).collect();
                    i.semplificazioni = semplificazioni;
                    i.correzioni_di = Some(id_progetto);
                });
                c.set_correzioni(modello(righe));
                conta_scelte(ui);
                c.set_note(modello(note));
                c.set_cercate(true);
            }
            Err(e) => errore(ui, &e),
        }
    });
}

pub fn scegli_correzione(ui: &Principale, indice: i32, scelta: bool) {
    let c = ui.global::<StatoCorrezioni>();
    let modello_c = c.get_correzioni();
    if let Some(mut riga) = modello_c.row_data(indice.max(0) as usize) {
        riga.scelta = scelta;
        modello_c.set_row_data(indice as usize, riga);
    }
    con(|i| if let Some(x) = i.correzioni.get_mut(indice.max(0) as usize) { x.1 = scelta; });
    conta_scelte(ui);
}

/// Quante correzioni sono scelte, e se TUTTE e' acceso: lo e' quando sono scelte tutte quelle che TUTTE sceglie.
fn conta_scelte(ui: &Principale) {
    let (scelte, tutte) = con(|i| {
        let mut correzioni = i.correzioni.iter().filter(|x| !i.semplificazioni.contains(&x.0)).peekable();
        (i.correzioni.iter().filter(|x| x.1).count(), correzioni.peek().is_some() && correzioni.all(|x| x.1))
    });
    let c = ui.global::<StatoCorrezioni>();
    c.set_scelte(scelte as i32);
    c.set_tutte_scelte(tutte);
}

/// TUTTE: sceglie (o toglie) tutte le correzioni. Le semplificazioni si scelgono solo una per una: TUTTE le puo' togliere,
/// non mettere.
pub fn tutte_le_correzioni(ui: &Principale, scelta: bool) {
    let quali: Vec<usize> = con(|i| i.correzioni.iter().enumerate()
        .filter(|(_, x)| !(scelta && i.semplificazioni.contains(&x.0))).map(|(k, _)| k).collect());
    for k in quali {
        scegli_correzione(ui, k as i32, scelta);
    }
}

/// Una correzione che accorcia il codice senza correggere un problema (`semplifica/<regola>`).
fn e_una_semplificazione(regola: &str) -> bool {
    regola.starts_with("semplifica/")
}

/// Applica le correzioni scelte: `fixes.apply fixes=<id,id>` (la finestra ha chiesto prima).
pub fn applica_correzioni(ui: &Principale) {
    let Some(p) = progetto_scelto() else { return };
    let scelte: Vec<String> = con(|i| i.correzioni.iter().filter(|x| x.1).map(|x| x.0.clone()).collect());
    if scelte.is_empty() {
        return;
    }
    let c = ui.global::<StatoCorrezioni>();
    c.set_applicando(true);
    let percorso = percorso_di(&p);
    let parametri = parametri_correzioni(&p, json!({"fixes": scelte.join(",")}));
    in_fondo_azione(ui, move || tcv::esegui(comando("applica_correzioni"), parametri, Some(&percorso)),
        |ui, esito| {
            let c = ui.global::<StatoCorrezioni>();
            c.set_applicando(false);
            match esito {
                Ok(r) => {
                    let testo = testo_di(&r, "text");
                    messaggio(ui, testo.lines().next().unwrap_or(""), false);
                    c.set_esito(s(&testo));
                    // la lista di prima non vale piu': si ricerca quando serve
                    c.set_correzioni(modello(vec![]));
                    c.set_note(modello(vec![]));
                    c.set_cercate(false);
                    c.set_scelte(0);
                    con(|i| i.correzioni.clear());
                }
                Err(e) => errore(ui, &e),
            }
        });
}

/// I parametri di fixes.list e fixes.apply: con un progetto non fidato `untrusted=true` (niente correzioni che
/// eseguono programmi del progetto), come le sue verifiche.
fn parametri_correzioni(p: &Value, mut parametri: Value) -> Value {
    if p.get("untrusted") == Some(&Value::Bool(true)) {
        parametri["untrusted"] = Value::Bool(true);
    }
    parametri
}

/// Che cosa tocca una correzione, per dirlo senza sigle: github (azioni e permessi dei workflow), librerie
/// (versioni fissate), falle (librerie con falle note da aggiornare), docker (immagini), semplifica (il codice si
/// accorcia e basta), codice (il resto).
pub fn tipo_di_correzione(file: &str, regola: &str) -> &'static str {
    let f = file.replace('\\', "/").to_lowercase();
    let nome = f.rsplit('/').next().unwrap_or(&f).to_string();
    if e_una_semplificazione(regola) {
        "semplifica"
    } else if regola == "vulnerable-dependency" {
        "falle"
    } else if f.starts_with(".github/") || f.contains("/.github/") {
        "github"
    } else if nome.starts_with("dockerfile") || nome.ends_with(".dockerfile") || (nome.contains("compose") && (nome.ends_with(".yml") || nome.ends_with(".yaml"))) {
        "docker"
    } else if nome.starts_with("requirements") || ["pyproject.toml", "setup.cfg", "pipfile", "package.json", "cargo.toml", "go.mod", "gemfile",
        "composer.json", "pom.xml", "build.gradle"].contains(&nome.as_str()) || nome.ends_with(".csproj") {
        "librerie"
    } else {
        "codice"
    }
}

/// La scritta breve di un tipo, al posto della regola nella vista semplice.
fn etichetta_correzione(tipo: &str) -> &'static str {
    match tipo {
        "github" => "GITHUB",
        "docker" => "DOCKER",
        "librerie" => it_en("LIBRERIE", "LIBRARIES"),
        "falle" => it_en("FALLA NOTA", "KNOWN FLAW"),
        "semplifica" => it_en("SI ACCORCIA", "GETS SHORTER"),
        _ => it_en("CODICE", "CODE"),
    }
}

/// Cosa sono le correzioni trovate, in parole semplici e con tutti i tipi che ci sono; e, se sono piu' dei
/// problemi che TCV sistema da solo fra quelli contati (`sistemabili`, summary.read fixable), perche'.
pub fn correzioni_trovate(tipi: &[&str], sistemabili: usize) -> String {
    if tipi.is_empty() {
        return String::new();
    }
    let en = inglese();
    let mut parti = vec![];
    for tipo in ["github", "librerie", "docker", "falle", "codice", "semplifica"] {
        let n = tipi.iter().filter(|t| **t == tipo).count();
        if n == 0 {
            continue;
        }
        parti.push(match (tipo, en) {
            ("github", false) => format!("{n} nelle impostazioni di GitHub"),
            ("github", true) => format!("{n} in the GitHub settings"),
            ("librerie", false) => format!("{n} nelle versioni delle librerie"),
            ("librerie", true) => format!("{n} in the library versions"),
            ("docker", false) => format!("{n} nelle immagini Docker"),
            ("docker", true) => format!("{n} in the Docker images"),
            ("falle", false) => format!("{n} per librerie con falle note da aggiornare"),
            ("falle", true) => format!("{n} for libraries with known flaws to upgrade"),
            ("semplifica", false) => format!("{n} per accorciare il codice (non {}: decidi tu)", if n == 1 { "scelta" } else { "scelte" }),
            ("semplifica", true) => format!("{n} to make the code shorter (not chosen: you decide)"),
            (_, false) => if n == 1 { "1 piccola correzione nel codice".to_string() } else { format!("{n} piccole correzioni nel codice") },
            (_, true) => if n == 1 { "1 small fix in the code".to_string() } else { format!("{n} small fixes in the code") },
        });
    }
    let tutte = tipi.len();
    let mut t = match (en, tutte) {
        (false, 1) => format!("Trovata 1: {}.", parti.join(", ")),
        (false, _) => format!("Trovate {tutte}: {}.", parti.join(", ")),
        (true, _) => format!("Found {tutte}: {}.", parti.join(", ")),
    };
    // le semplificazioni non rendono piu' sicuro niente: la frase e' sulle altre
    if tipi.iter().filter(|x| **x != "semplifica").count() > sistemabili {
        t.push(' ');
        t.push_str(&match (en, sistemabili) {
            (false, 0) => "Nessuna sistema un problema contato nei numeri: rendono più sicuro il progetto dove i numeri non contano (collaudi, esempi, codice mai usato, risultati informativi).".to_string(),
            (true, 0) => "None of them fixes a problem counted in the numbers: they make the project safer where the numbers do not count (tests, examples, code that is never used, informational findings).".to_string(),
            (false, 1) => "1 sistema un problema contato nei numeri; le altre rendono più sicuro il progetto dove i numeri non contano (collaudi, esempi, codice mai usato, risultati informativi).".to_string(),
            (true, 1) => "1 fixes a problem counted in the numbers; the others make the project safer where the numbers do not count (tests, examples, code that is never used, informational findings).".to_string(),
            (false, k) => format!("{k} sistemano problemi contati nei numeri; le altre rendono più sicuro il progetto dove i numeri non contano (collaudi, esempi, codice mai usato, risultati informativi)."),
            (true, k) => format!("{k} fix problems counted in the numbers; the others make the project safer where the numbers do not count (tests, examples, code that is never used, informational findings)."),
        });
    }
    t
}

// ---------------------------------------------------------------- le impostazioni

const SOGLIE: [&str; 6] = ["critical", "high", "medium", "low", "info", "none"];

/// Le impostazioni del progetto scelto: `settings.read`.
pub fn leggi_impostazioni(ui: &Principale) {
    let Some(p) = progetto_scelto() else { return };
    let im = ui.global::<StatoImpostazioni>();
    im.set_caricando(true);
    let percorso = percorso_di(&p);
    let id_progetto = testo_di(&p, "id");
    in_fondo(ui, move || tcv::leggi(&[(comando("leggi_impostazioni"), json!({}))], Some(&percorso)), move |ui, esito| {
        let im = ui.global::<StatoImpostazioni>();
        im.set_caricando(false);
        if con(|i| i.scelto.as_deref() != Some(id_progetto.as_str())) {
            return;
        }
        match esito {
            Ok(v) => {
                let d = v.into_iter().next().and_then(|x| x.get("data").cloned()).unwrap_or(Value::Null);
                mostra_impostazioni(ui, &d);
            }
            Err(e) => errore(ui, &e),
        }
    });
}

fn mostra_impostazioni(ui: &Principale, d: &Value) {
    let im = ui.global::<StatoImpostazioni>();
    let si = |k: &str| d.get(k) == Some(&Value::Bool(true));
    im.set_soglia(SOGLIE.iter().position(|x| *x == testo_di(d, "fail_on")).unwrap_or(5) as i32);
    im.set_solo_nuovi(si("only_new"));
    im.set_cache(si("cache"));
    im.set_online(si("online_dependencies"));
    im.set_test(si("tests"));
    im.set_timeout(s(&conto(d, "timeout").replace('—', "")));
    let escludi: Vec<String> = d.get("exclude").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    im.set_escludi(s(&escludi.join(", ")));
    let hook = d.get("hook").cloned().unwrap_or(Value::Null);
    im.set_git(hook.get("git") == Some(&Value::Bool(true)));
    im.set_hook(hook.get("installed") == Some(&Value::Bool(true)));
    let avvisi: Vec<String> = d.get("warnings").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    im.set_avvisi(s(&avvisi.join("\n")));
    let file = progetto_scelto().map(|p| percorso_di(&p).join(".tcv.toml").display().to_string()).unwrap_or_default();
    im.set_file(s(&if si("file") { file } else { format!("{file} {}", it_en("non c'è ancora: si crea alla prima scelta diversa da quelle predefinite", "does not exist yet: it is created with the first choice that differs from the defaults")) }));
    im.set_letto(true);
}

/// Cambia un'impostazione: `settings.change <nome>=<valore>`. Il valore scritto diventa il tipo che il
/// comando vuole; se non va bene, lo dice tcv.
pub fn cambia_impostazione(ui: &Principale, nome: &str, valore: &str) {
    let Some(p) = progetto_scelto() else { return };
    if !prendi(ui, "impostazioni") {
        return;   // un altro cambio e' in corso: le leve sono spente, e un doppio clic non scrive due volte
    }
    let v = match nome {
        "only_new" | "cache" | "online_dependencies" | "tests" => Value::Bool(valore == "true"),
        "timeout" => valore.trim().parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::from(valore)),
        "exclude" => Value::Array(valore.split(',').map(str::trim).filter(|x| !x.is_empty()).map(Value::from).collect()),
        _ => Value::from(valore),
    };
    let mut parametri = Map::new();
    parametri.insert(nome.to_string(), v);
    let percorso = percorso_di(&p);
    in_fondo_azione(ui, move || tcv::esegui(comando("cambia_impostazione"), Value::Object(parametri), Some(&percorso)), |ui, esito| {
        lascia(ui, "impostazioni");
        dopo_un_azione(ui, esito);
        leggi_impostazioni(ui);
    });
}

/// Mette o toglie l'hook Git: `settings.install_hook` / `settings.remove_hook`.
pub fn hook(ui: &Principale, acceso: bool) {
    let Some(p) = progetto_scelto() else { return };
    if !prendi(ui, "impostazioni") {
        return;
    }
    let percorso = percorso_di(&p);
    let bottone = if acceso { "installa_hook" } else { "rimuovi_hook" };
    in_fondo_azione(ui, move || tcv::esegui(comando(bottone), json!({}), Some(&percorso)), |ui, esito| {
        lascia(ui, "impostazioni");
        dopo_un_azione(ui, esito);
        leggi_impostazioni(ui);
    });
}

/// Aggiunge un progetto all'elenco: `projects.add source=<...>`.
pub fn aggiungi_progetto(ui: &Principale) {
    let im = ui.global::<StatoImpostazioni>();
    let sorgente = im.get_sorgente().to_string();
    if !prendi(ui, "impostazioni") {
        return;   // AGGIUNGI premuto due volte: un progetto solo
    }
    in_fondo_azione(ui, move || tcv::esegui(comando("aggiungi_progetto"), json!({"source": sorgente}), Some(&cartella_progetti())), |ui, esito| {
        lascia(ui, "impostazioni");
        if esito.is_ok() {
            ui.global::<StatoImpostazioni>().set_sorgente(s(""));
        }
        dopo_un_azione(ui, esito);
        rileggi(ui);
    });
}

/// Toglie un progetto dall'elenco: `projects.remove` (la finestra ha chiesto prima).
///
/// La domanda segue il progetto per id anche se la lista si riordina mentre e' aperta (`mostra_progetti`): qui
/// l'indice e la lista sono quelli che la domanda mostra.
pub fn togli_progetto(ui: &Principale) {
    let im = ui.global::<StatoImpostazioni>();
    let indice = im.get_da_togliere();
    im.set_da_togliere(-1);
    let Some(id) = con(|i| usize::try_from(indice).ok().and_then(|n| i.progetti.get(n)).map(|p| testo_di(p, "id"))) else { return };
    if !prendi(ui, "impostazioni") {
        return;
    }
    in_fondo_azione(ui, move || tcv::esegui(comando("togli_progetto"), json!({"project": id}), Some(&cartella_progetti())), |ui, esito| {
        lascia(ui, "impostazioni");
        dopo_un_azione(ui, esito);
        rileggi(ui);
    });
}

// ---------------------------------------------------------------- la lingua

/// Le preferenze salvate (`preferences.read`), lette prima di mostrare la finestra: per partire gia' nella lingua
/// giusta e con la misura e la posizione dell'ultima volta. None se tcv non risponde.
pub fn preferenze_di_partenza() -> Option<Value> {
    let r = tcv::leggi(&[(comando("leggi_preferenze"), json!({}))], Some(&cartella_progetti())).ok()?;
    r.into_iter().next().and_then(|x| x.get("data").cloned())
}

/// La lingua in uso nelle preferenze lette (campo in_use).
pub fn lingua_di(pref: &Value) -> Option<String> {
    let in_uso = testo_di(pref, "in_use");
    (!in_uso.is_empty()).then_some(in_uso)
}

/// La finestra ricordata nelle preferenze lette (campo window: x, y, width, height, maximized), se c'e'.
pub fn posto_di(pref: &Value) -> Option<crate::schermo::Posto> {
    pref.get("window").and_then(crate::schermo::Posto::da_json)
}

/// Ricorda misura, posizione e «ingrandita» della finestra per la prossima volta: `preferences.change window=...`
/// (alla chiusura, solo se sono cambiate).
pub fn ricorda_posto(p: &crate::schermo::Posto) -> Result<Value, tcv::Errore> {
    tcv::esegui(comando("ricorda_finestra"), json!({"window": p.in_json()}), Some(&cartella_progetti()))
}

/// Le preferenze lette (`preferences.read`): la scelta mostrata nelle Impostazioni e, se TCV_LANG non la
/// forza, la lingua della finestra. Restituisce true se la lingua e' cambiata (allora si rilegge tutto).
fn applica_preferenze(ui: &Principale, pref: &Value) -> bool {
    if !pref.is_object() {
        return false;
    }
    let esperta = esperta_forzata().unwrap_or(pref.get("expert") == Some(&Value::Bool(true)));
    let st = ui.global::<Stato>();
    if st.get_esperta() != esperta {
        st.set_esperta(esperta);
        con(|i| i.risultati_di = None);   // i filtri dei Problemi cambiano
    }
    let sl = ui.global::<StatoLingua>();
    sl.set_scelta(match testo_di(pref, "language").as_str() { "it" => 1, "en" => 2, _ => 0 });
    sl.set_sistema(s(&testo_di(pref, "system")));
    sl.set_forzata(s(lingua::forzata().unwrap_or("")));
    let file = testo_di(pref, "file");
    if !file.is_empty() {
        con(|i| i.file_preferenze = Some(PathBuf::from(file)));
    }
    if lingua::forzata().is_some() {
        return false;
    }
    let in_uso = testo_di(pref, "in_use");
    if in_uso.is_empty() || !lingua::imposta(&in_uso) {
        return false;
    }
    lingua_cambiata(ui);
    true
}

/// La lingua e' cambiata: i testi @tr sono gia' nuovi; si rilegge cio' che hanno scritto il Rust e tcv nella
/// lingua di prima (il riassunto di Controlla, le richieste e il prompt, i problemi, le correzioni trovate).
fn lingua_cambiata(ui: &Principale) {
    prompt::azzera(ui, true);
    let c = ui.global::<StatoCorrezioni>();
    c.set_correzioni(modello(vec![]));
    c.set_note(modello(vec![]));
    c.set_cercate(false);
    c.set_esito(s(""));
    c.set_scelte(0);
    ui.global::<StatoImpostazioni>().set_letto(false);
    con(|i| {
        i.risultati_di = None;
        i.correzioni.clear();
        i.correzioni_di = None;
    });
    rileggi(ui);
    vista_mostrata(ui, &ui.global::<Stato>().get_vista());
}

/// La lingua scelta nelle Impostazioni (0 automatica, 1 italiano, 2 inglese): `preferences.change`, poi si
/// rilegge, e la finestra passa alla lingua nuova (i comandi tcv lanciati da qui la seguono da soli).
pub fn cambia_lingua(ui: &Principale, scelta: i32) {
    let valore = ["auto", "it", "en"][scelta.clamp(0, 2) as usize];
    ui.global::<StatoLingua>().set_scelta(scelta);
    in_fondo_azione(ui, move || tcv::esegui(comando("cambia_lingua"), json!({"language": valore}), Some(&cartella_progetti())), |ui, esito| {
        if let Err(e) = esito {
            errore(ui, &e);
        } else if let Some(f) = lingua::forzata() {
            messaggio(ui, &format!("{} TCV_LANG={f}", it_en("scelta salvata; per ora vale", "choice saved; for now it is")), false);
        }
        rileggi(ui);
    });
}

/// La vista esperta accesa o spenta nelle Impostazioni: `preferences.change expert=<si'|no>`, poi si rilegge.
pub fn cambia_esperta(ui: &Principale, accesa: bool) {
    ui.global::<Stato>().set_esperta(accesa);
    con(|i| i.risultati_di = None);
    if esperta_forzata().is_some() {
        forza_esperta(accesa);   // PROVE: `--esperta` non tocca le preferenze
        vista_mostrata(ui, &ui.global::<Stato>().get_vista());
        return;
    }
    if !prendi(ui, "impostazioni") {
        ui.global::<Stato>().set_esperta(!accesa);   // un altro cambio e' in corso: la leva torna com'era
        return;
    }
    in_fondo_azione(ui, move || tcv::esegui(comando("cambia_esperta"), json!({"expert": accesa}), Some(&cartella_progetti())), |ui, esito| {
        lascia(ui, "impostazioni");
        if let Err(e) = esito {
            errore(ui, &e);
        }
        rileggi(ui);
        vista_mostrata(ui, &ui.global::<Stato>().get_vista());
    });
}

// ---------------------------------------------------------------- i file guardati

/// Una volta al secondo: se i file di stato sono cambiati rispetto alla base (per esempio dal terminale, anche
/// mentre la finestra leggeva), la finestra rilegge tutto. La base nuova la da' la rilettura (guarda.rs).
pub fn guarda(ui: &Principale) {
    if con(|i| i.occupati) > 0 || FIRMA_IN_CORSO.swap(true, Ordering::SeqCst) {
        return;
    }
    let file = file_guardati();
    let debole = ui.as_weak();
    std::thread::spawn(move || {
        let ora = guarda::impronte(&file);
        let _ = debole.upgrade_in_event_loop(move |ui| {
            FIRMA_IN_CORSO.store(false, Ordering::SeqCst);
            if con(|i| i.occupati) > 0 {
                return;   // e' partito un comando: si riguarda quando ha finito
            }
            let cambiato = con(|i| match i.base.as_mut() {
                Some(b) => guarda::cambiati(b, &ora),
                None => false,   // la prima rilettura non e' ancora tornata: la base la mette lei
            });
            if cambiato {
                rileggi_tutto(&ui);
            }
        });
    });
}

/// Una volta al secondo: se nessun elemento ha la tastiera (quello che l'aveva e' sparito: un campo rifatto, una
/// sezione nascosta), la riprende la finestra, cosi' F5 funziona sempre. Slint non lo dice con un'API pubblica: si
/// guarda dentro la finestra con l'API interna della stessa versione (1.19, fissata in Cargo.lock; a un cambio di
/// versione di Slint, se cambia, non compila e si vede subito).
pub fn tastiera(ui: &Principale) {
    use slint::private_unstable_api::re_exports::WindowInner;
    let persa = WindowInner::from_pub(ui.window()).focus_item.borrow().upgrade().is_none();
    if persa {
        ui.invoke_rimetti_tastiera();
    }
}

/// Rilegge i progetti e la vista aperta (F5, i file cambiati).
pub fn rileggi_tutto(ui: &Principale) {
    rileggi(ui);
    con(|i| i.risultati_di = None);
    vista_mostrata(ui, &ui.global::<Stato>().get_vista());
}

/// Quanti comandi stanno girando (per le foto: si aspetta che finiscano).
pub fn occupati() -> usize {
    con(|i| i.occupati)
}

/// Collega i bottoni delle viste alle loro funzioni.
pub fn collega(ui: &Principale) {
    let st = ui.global::<Stato>();
    let d = ui.as_weak();
    st.on_rileggi(move || if let Some(ui) = d.upgrade() { rileggi_tutto(&ui) });
    let d = ui.as_weak();
    st.on_smetti_di_aspettare(move || if let Some(ui) = d.upgrade() { smetti_di_aspettare(&ui) });
    let d = ui.as_weak();
    st.on_scegli(move |i| if let Some(ui) = d.upgrade() { scegli(&ui, i) });
    let d = ui.as_weak();
    st.on_apri(move |i| if let Some(ui) = d.upgrade() {
        scegli(&ui, i);
        vedi_problemi(&ui, "", None);
    });
    let d = ui.as_weak();
    st.on_cambia_esperta(move |v| if let Some(ui) = d.upgrade() { cambia_esperta(&ui, v) });
    let d = ui.as_weak();
    st.on_apri_documento(move |id, f| if let Some(ui) = d.upgrade() { documenti::apri_documento(&ui, &id, &f) });
    let d = ui.as_weak();
    st.on_apri_riepilogo(move |f| if let Some(ui) = d.upgrade() { documenti::apri_riepilogo(&ui, &f) });
    let d = ui.as_weak();
    st.on_segui_consiglio(move |i| if let Some(ui) = d.upgrade() { segui_consiglio(&ui, i) });
    let d = ui.as_weak();
    st.on_vista_cambiata(move |v| if let Some(ui) = d.upgrade() { vista_mostrata(&ui, &v) });
    let d = ui.as_weak();
    st.on_togli_messaggio(move || if let Some(ui) = d.upgrade() { messaggio(&ui, "", false) });

    let c = ui.global::<StatoControlla>();
    let d = ui.as_weak();
    c.on_sistemali(move || if let Some(ui) = d.upgrade() { prompt::apri_con(&ui, "fix", Some(String::new()), &[]) });
    let d = ui.as_weak();
    c.on_vedi(move |g| if let Some(ui) = d.upgrade() { vedi_problemi(&ui, &g, None) });
    let d = ui.as_weak();
    c.on_apri_peggiore(move |i| if let Some(ui) = d.upgrade() { apri_peggiore(&ui, i) });
    let d = ui.as_weak();
    c.on_correzioni(move || if let Some(ui) = d.upgrade() { apri_correzioni(&ui) });
    let d = ui.as_weak();
    c.on_aggiungi(move || if let Some(ui) = d.upgrade() { aggiungi_cartella(&ui) });

    let v = ui.global::<StatoVerifica>();
    let d = ui.as_weak();
    v.on_avvia(move || if let Some(ui) = d.upgrade() { verifica(&ui) });
    let d = ui.as_weak();
    v.on_ferma(move || if let Some(ui) = d.upgrade() { ferma(&ui) });

    let r = ui.global::<StatoRisultati>();
    let d = ui.as_weak();
    r.on_filtri_cambiati(move || if let Some(ui) = d.upgrade() { leggi_risultati(&ui) });
    let d = ui.as_weak();
    r.on_scegli(move |i| if let Some(ui) = d.upgrade() { apri_risultato(&ui, i) });
    let d = ui.as_weak();
    r.on_giudica(move |v| if let Some(ui) = d.upgrade() { giudica(&ui, &v) });
    let d = ui.as_weak();
    r.on_togli(move || if let Some(ui) = d.upgrade() { togli_verdetto(&ui) });
    let d = ui.as_weak();
    r.on_non_mi_serve(move || if let Some(ui) = d.upgrade() { non_mi_serve(&ui) });
    let d = ui.as_weak();
    r.on_rimetti(move || if let Some(ui) = d.upgrade() { rimetti(&ui) });
    let d = ui.as_weak();
    r.on_chiedi(move |q| if let Some(ui) = d.upgrade() { chiedi_a_claude(&ui, &q) });

    prompt::collega(ui);

    let sl = ui.global::<StatoLingua>();
    let d = ui.as_weak();
    sl.on_cambia(move |i| if let Some(ui) = d.upgrade() { cambia_lingua(&ui, i) });

    let c = ui.global::<StatoCorrezioni>();
    let d = ui.as_weak();
    c.on_cerca(move || if let Some(ui) = d.upgrade() { cerca_correzioni(&ui) });
    let d = ui.as_weak();
    c.on_scegli(move |i, v| if let Some(ui) = d.upgrade() { scegli_correzione(&ui, i, v) });
    let d = ui.as_weak();
    c.on_tutte(move |v| if let Some(ui) = d.upgrade() { tutte_le_correzioni(&ui, v) });
    let d = ui.as_weak();
    c.on_applica(move || if let Some(ui) = d.upgrade() { applica_correzioni(&ui) });

    let im = ui.global::<StatoImpostazioni>();
    let d = ui.as_weak();
    im.on_cambia(move |n, v| if let Some(ui) = d.upgrade() { cambia_impostazione(&ui, &n, &v) });
    let d = ui.as_weak();
    im.on_hook_cambia(move |v| if let Some(ui) = d.upgrade() { hook(&ui, v) });
    let d = ui.as_weak();
    im.on_aggiungi(move || if let Some(ui) = d.upgrade() { aggiungi_progetto(&ui) });
    let d = ui.as_weak();
    im.on_togli(move || if let Some(ui) = d.upgrade() { togli_progetto(&ui) });
}

#[cfg(test)]
mod prove {
    use super::*;

    /// Punto 9 (1.1.7): «Togliere X?» resta su X anche se l'elenco si rilegge mentre la domanda e' aperta (un
    /// progetto aggiunto o tolto dal terminale sposta gli indici); se X non c'e' piu', la domanda si chiude.
    #[test]
    fn la_domanda_di_togliere_segue_il_progetto_non_la_posizione() {
        let prima = vec![json!({"id": "a"}), json!({"id": "b"}), json!({"id": "c"})];
        let dopo = vec![json!({"id": "nuovo"}), json!({"id": "a"}), json!({"id": "c"})];
        assert_eq!(stesso_progetto(&prima, &dopo, 2), 2);    // c resta c
        assert_eq!(stesso_progetto(&prima, &dopo, 0), 1);    // a si e' spostato
        assert_eq!(stesso_progetto(&prima, &dopo, 1), -1);   // b non c'e' piu': la domanda si chiude
        assert_eq!(stesso_progetto(&prima, &dopo, -1), -1);  // nessuna domanda aperta
        assert_eq!(stesso_progetto(&prima, &dopo, 7), -1);
    }

    /// Punto 9 (1.1.7): un verdetto va al risultato che si sta guardando, mai a quello di prima: finche' il
    /// dettaglio del risultato appena aperto non e' arrivato, i bottoni del verdetto non hanno un bersaglio.
    #[test]
    fn il_verdetto_va_al_risultato_che_si_vede() {
        assert_eq!(bersaglio_del_verdetto(Some("f2"), Some("f2"), false).as_deref(), Some("f2"));
        assert_eq!(bersaglio_del_verdetto(Some("f2"), Some("f1"), true), None);   // si vede ancora f1
        assert_eq!(bersaglio_del_verdetto(Some("f2"), Some("f2"), true), None);   // f2 si sta ricaricando
        assert_eq!(bersaglio_del_verdetto(Some("f2"), None, false), None);
        assert_eq!(bersaglio_del_verdetto(None, Some("f1"), false), None);
    }

    #[test]
    fn il_tracciato_va_da_sinistra_a_destra() {
        assert_eq!(tracciato(&[json!(0), json!(100)]), "M0.0 21.0 L90.0 1.0");
        assert_eq!(tracciato(&[json!(50)]), "");
        assert_eq!(tracciato(&[json!(10), Value::Null, json!(20)]), "M0.0 19.8 L90.0 17.6");
    }

    #[test]
    fn un_progetto_mai_verificato_ha_i_trattini() {
        let p = progetto(&json!({"id": "abc", "name": "X", "source": "github:a/b", "checked": null}));
        assert_eq!(p.sicurezza, -1);
        assert_eq!(p.gravi.as_str(), "—");
        assert_eq!(p.verificato.as_str(), "mai");
        assert!(p.clone);
    }

    /// Quanto vale il voto di sicurezza (`security_state`): parziale tiene il numero, non valutabile non ne ha; un report
    /// di una versione prima non lo dice e si mostra come prima.
    #[test]
    fn il_voto_dice_quanto_vale() {
        let meta = progetto(&json!({"id": "a", "security": 85, "security_state": "partial", "defects": 70}));
        assert_eq!((meta.sicurezza, meta.parziale, meta.non_valutabile), (85, true, false));
        let nessuno = progetto(&json!({"id": "a", "security": null, "security_state": "none", "defects": 70}));
        assert_eq!((nessuno.sicurezza, nessuno.parziale, nessuno.non_valutabile, nessuno.difetti), (-1, false, true, 70));
        for p in [json!({"id": "a", "security": 85, "security_state": "full"}), json!({"id": "a", "security": 85})] {
            let p = progetto(&p);
            assert_eq!((p.sicurezza, p.parziale, p.non_valutabile), (85, false, false));
        }
    }

    /// Punto 2 (1.1.7): la variazione della sicurezza si legge da `security_change`, il nome che projects.read
    /// usa dalla 1.1.6 (prima la finestra leggeva `cambio_sicurezza` e la variazione non compariva mai).
    #[test]
    fn la_variazione_della_sicurezza_si_vede() {
        let su = progetto(&json!({"id": "a", "name": "A", "security": 80, "security_change": 3}));
        assert_eq!((su.cambio.as_str(), su.peggiora), ("+3", false));
        let giu = progetto(&json!({"id": "a", "name": "A", "security": 70, "security_change": -5}));
        assert_eq!((giu.cambio.as_str(), giu.peggiora), ("-5", true));
        assert_eq!(progetto(&json!({"id": "a", "security_change": 0})).cambio.as_str(), "");
    }

    #[test]
    fn la_spiegazione_si_divide_nelle_sue_parti() {
        let testo = "Dati esterni diventano un percorso di file\ngravita' alta, ...\n\nCosa succede\nIl messaggio\n\nIl significato.\n\n\
            Il codice\n>  750      x()\n\nPerche' e' un problema\nSi esce dalla cartella.\n\nCome correggerlo\nUsare resolve().\nOppure basename.\n\n\
            Esempio sbagliato\n    open(nome)\nEsempio corretto\n    open(base / nome)\n    ok()\n\nDa sapere\nCWE-22\n\nLa pagina della regola: tcv regola x";
        let sp = spiegazione(testo);
        assert_eq!(sp.titolo, "Dati esterni diventano un percorso di file");
        assert_eq!(sp.cosa, "Il messaggio\n\nIl significato.");
        assert_eq!(sp.perche, "Si esce dalla cartella.");
        assert_eq!(sp.come, "Usare resolve().\nOppure basename.");
        assert_eq!(sp.sbagliato, "open(nome)");
        assert_eq!(sp.corretto, "open(base / nome)\nok()");
        let en = spiegazione("T\nx\n\nWhat happens\nA\n\nHow to fix it\nB");
        assert_eq!((en.cosa.as_str(), en.come.as_str(), en.perche.as_str()), ("A", "B", ""));
    }

    #[test]
    fn i_filtri_dei_problemi() {
        // semplice: solo quelli che contano; GRAVI = gravita' minima high; un gruppo = bucket
        assert_eq!(Value::Object(filtri_risultati(0, false, 0, 0, false, false)), json!({"counted": true}));
        assert_eq!(Value::Object(filtri_risultati(1, false, 0, 0, false, false)), json!({"counted": true, "severity": "high"}));
        assert_eq!(Value::Object(filtri_risultati(4, false, 0, 0, false, false)), json!({"counted": true, "bucket": "deps"}));
        // esperta: i filtri di sempre, e la gravita' scelta vince su GRAVI
        assert_eq!(Value::Object(filtri_risultati(1, true, 1, 3, true, false)), json!({"status": "suppressed", "severity": "medium", "pending_review": true}));
        assert_eq!(Value::Object(filtri_risultati(5, true, 2, 0, false, true)), json!({"status": "all", "new": true, "bucket": "complexity"}));
        // esperta, attivi: GRAVI e i gruppi hanno i problemi che contano (i numeri della scheda e dei consigli);
        // TUTTI resta con tutti gli attivi
        assert_eq!(Value::Object(filtri_risultati(1, true, 0, 0, false, false)), json!({"status": "active", "counted": true, "severity": "high"}));
        assert_eq!(Value::Object(filtri_risultati(2, true, 0, 0, false, false)), json!({"status": "active", "counted": true, "bucket": "security"}));
        assert_eq!(Value::Object(filtri_risultati(0, true, 0, 0, false, false)), json!({"status": "active"}));
        // si puo' semplificare: non sono errori, quindi ne' `counted` ne' gravita', nella vista semplice e in quella esperta
        assert_eq!(Value::Object(filtri_risultati(6, false, 0, 0, false, false)), json!({"bucket": "simplify", "status": "all"}));
        assert_eq!(Value::Object(filtri_risultati(6, true, 1, 3, true, true)), json!({"bucket": "simplify", "status": "all", "new": true}));
    }

    #[test]
    fn la_riga_di_quanto_si_semplifica() {
        assert_eq!(riga_semplifica(12, 85, false), "12 punti si possono semplificare: 85 righe in meno");
        assert_eq!(riga_semplifica(1, 1, false), "1 punto si può semplificare: 1 riga in meno");
        assert_eq!(riga_semplifica(12, 85, true), "12 spots can be simplified: 85 fewer lines");
        assert_eq!(riga_semplifica(1, 1, true), "1 spot can be simplified: 1 fewer line");
        assert_eq!(riga_semplifica(0, 0, false), "");
        assert_eq!((quanti_nella_lista(1, true, false).as_str(), quanti_nella_lista(3, true, true).as_str()), ("1 punto", "3 spots"));
        assert_eq!((quanti_nella_lista(1, false, false).as_str(), quanti_nella_lista(0, false, true).as_str()), ("1 problema", "0 problems"));
    }

    #[test]
    fn i_punti_da_semplificare_si_dividono_fra_da_fare_e_messi_da_parte() {
        let f = |id: &str, saved: i64, stato: &str| json!({"id": id, "saved": saved, "status": stato});
        let lista = [f("a", 2, "active"), f("b", 9, "active"), f("c", 4, "active"), f("d", 5, "suppressed"), f("e", 6, "suppressed"), f("g", 7, "suppressed")];
        let verdetti: HashMap<String, Value> = [("c", "false_positive"), ("d", "false_positive"), ("a", "confirmed")].into_iter()
            .map(|(k, v)| (k.to_string(), json!({"verdict": v}))).collect();
        let ids = |v: &[Value]| v.iter().map(|x| testo_di(x, "id")).collect::<Vec<_>>();
        // e: soppresso per un altro motivo; g: gli si e' appena tolto il verdetto, torna senza aspettare il controllo
        let (da_fare, messi) = da_semplificare(&lista, &verdetti, &HashSet::from(["g".to_string()]));
        assert_eq!(ids(&da_fare), ["b", "g", "a"]);
        assert_eq!(ids(&messi), ["d", "c"]);
    }

    #[test]
    fn un_tcv_che_non_conosce_il_gruppo_non_e_un_guasto() {
        let rifiuto = |t: &str| tcv::errore(&json!({"ok": false, "error": t}).to_string(), Some(1));
        assert!(gruppo_sconosciuto(&rifiuto("line 1: findings.list: bucket: given \"simplify\", accepted: security, bugs, deps, complexity")));
        assert!(!gruppo_sconosciuto(&rifiuto("line 1: findings.list: il report non si legge")));
        assert!(!gruppo_sconosciuto(&tcv::errore("Traceback\nValueError: bucket simplify", Some(1))));
    }

    #[test]
    fn il_codice_di_una_proposta_riga_per_riga() {
        let righe: Vec<(String, String)> = righe_di_codice("a\n\tb\r\n\nc\n", 9).iter().map(|x| (x.n.to_string(), x.testo.to_string())).collect();
        assert_eq!(righe, [("9", "a"), ("10", "    b"), ("11", ""), ("12", "c")].map(|(n, t)| (n.to_string(), t.to_string())));
        // un «dopo» vuoto: quelle righe spariscono, il riquadro resta con una riga vuota
        assert_eq!(righe_di_codice("", 3).len(), 1);
    }

    #[test]
    fn la_tabella_conta_come_la_scheda() {
        let p = progetto(&json!({"id": "a", "name": "A", "checked": "2026-12-24T10:00:00+00:00", "active": 322, "counted": 230,
                                 "report_unreadable": false, "source": r"\\?\C:\lungo\progetto"}));
        assert_eq!(p.attivi.as_str(), "230");
        assert_eq!(p.sorgente.as_str(), r"C:\lungo\progetto");
        let p = progetto(&json!({"id": "a", "name": "A", "checked": null, "report_unreadable": true}));
        assert!(p.illeggibile);
        assert_eq!(p.verificato.as_str(), "report illeggibile");
    }

    #[test]
    fn chi_non_conta_si_dice() {
        let d = json!({"all_active": 322, "active": 230, "not_counted": {"total": 92, "info": 81, "tests": 0, "examples": 0, "unused": 11, "false_positive": 0}});
        assert_eq!(scomposizione(&d), "322 risultati attivi: 230 contano · 81 informativi · 11 nel codice mai usato");
        let d = json!({"all_active": 3, "active": 1, "not_counted": {"total": 2, "info": 1, "false_positive": 1}});
        assert_eq!(scomposizione(&d), "3 risultati attivi: 1 contano · 1 informativo · 1 falso allarme");
        assert_eq!(scomposizione(&json!({"all_active": 5, "active": 5, "not_counted": {"total": 0}})), "");
        assert_eq!(scomposizione(&json!({"state": "never"})), "");
    }

    #[test]
    fn le_correzioni_in_parole_semplici() {
        assert_eq!(tipo_di_correzione(".github/workflows/ci.yml", "unpinned-action"), "github");
        assert_eq!(tipo_di_correzione(r"app\requirements-dev.txt", "unpinned-requirement"), "librerie");
        assert_eq!(tipo_di_correzione("requirements.txt", "vulnerable-dependency"), "falle");
        assert_eq!(tipo_di_correzione("docker/Dockerfile", "unpinned-image"), "docker");
        assert_eq!(tipo_di_correzione("compose.yaml", "unpinned-image"), "docker");
        assert_eq!(tipo_di_correzione("src/app.py", "yaml-load"), "codice");
        // prima: «azioni GitHub bloccate allo SHA, versioni fissate…» anche con solo correzioni nel codice
        assert_eq!(correzioni_trovate(&["codice"; 4], 0), "Trovate 4: 4 piccole correzioni nel codice. Nessuna sistema un problema \
            contato nei numeri: rendono più sicuro il progetto dove i numeri non contano (collaudi, esempi, codice mai usato, risultati informativi).");
        assert_eq!(correzioni_trovate(&["github", "codice", "github"], 3), "Trovate 3: 2 nelle impostazioni di GitHub, 1 piccola correzione nel codice.");
        assert!(correzioni_trovate(&["falle", "librerie", "docker"], 1).starts_with("Trovate 3: 1 nelle versioni delle librerie, 1 nelle immagini Docker, 1 per librerie con falle note da aggiornare. 1 sistema un problema"));
        assert_eq!(correzioni_trovate(&[], 0), "");
        // chi accorcia il codice non rende piu' sicuro niente, e non e' scelto da solo
        assert_eq!(tipo_di_correzione("src/app.py", "semplifica/any-all"), "semplifica");
        assert_eq!(correzioni_trovate(&["semplifica", "semplifica"], 0), "Trovate 2: 2 per accorciare il codice (non scelte: decidi tu).");
        assert_eq!(correzioni_trovate(&["codice", "semplifica"], 1), "Trovate 2: 1 piccola correzione nel codice, 1 per accorciare il codice (non scelta: decidi tu).");
        assert_eq!(parametri_correzioni(&json!({"untrusted": true}), json!({})), json!({"untrusted": true}));
        assert_eq!(parametri_correzioni(&json!({"untrusted": false}), json!({"fixes": "a,b"})), json!({"fixes": "a,b"}));
    }

    /// TUTTE sceglie le correzioni ma non le semplificazioni, che si scelgono solo una per una; e le puo' togliere.
    #[test]
    fn tutte_non_sceglie_le_semplificazioni() {
        crate::collaudi_ui::motore_di_prova();
        let ui = Principale::new().unwrap();
        let c = ui.global::<StatoCorrezioni>();
        c.set_correzioni(modello(vec![Correzione::default(), Correzione::default()]));
        con(|i| {
            i.correzioni = vec![("vera".into(), false), ("corta".into(), false)];
            i.semplificazioni = HashSet::from(["corta".to_string()]);
        });
        tutte_le_correzioni(&ui, true);
        assert_eq!((c.get_scelte(), c.get_tutte_scelte()), (1, true));
        scegli_correzione(&ui, 1, true);
        assert_eq!((c.get_scelte(), c.get_tutte_scelte()), (2, true));
        tutte_le_correzioni(&ui, false);
        assert_eq!((c.get_scelte(), c.get_tutte_scelte()), (0, false));
        con(|i| { i.correzioni.clear(); i.semplificazioni.clear(); });
    }

    #[test]
    fn l_esito_di_una_verifica() {
        let r = json!({"text": "x", "data": {"projects": [{"id": "a", "name": "A", "security": 90, "defects": 70, "error": null}], "unchanged": []}});
        assert_eq!(esito_verifica(&r), ("voto sicurezza 90/100 · voto codice 70/100".to_string(), 0));
        let r = json!({"data": {"projects": [{"id": "a", "security": 85, "security_state": "partial", "defects": 70, "error": null}]}});
        assert_eq!(esito_verifica(&r), ("voto sicurezza 85/100 (parziale) · voto codice 70/100".to_string(), 0));
        let r = json!({"data": {"projects": [{"id": "a", "security": null, "security_state": "none", "defects": 70, "error": null}]}});
        assert_eq!(esito_verifica(&r), ("sicurezza non valutabile · voto codice 70/100".to_string(), 0));
        let r = json!({"text": "x", "data": {"projects": [], "unchanged": ["A"]}});
        assert_eq!(esito_verifica(&r).1, 1);
        let r = json!({"text": "x", "data": {"projects": [{"id": "a", "name": "A", "security": null, "defects": null, "error": "git clone: no"}]}});
        assert_eq!(esito_verifica(&r), ("errore: git clone: no".to_string(), 2));
    }
}
