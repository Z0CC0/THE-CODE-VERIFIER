// COSA FARE ADESSO (vista esperta di Controlla): al massimo tre passi per la persona, in parole semplici,
// calcolati dai numeri che la finestra ha gia' letto (`projects.read` di ogni progetto). Nessun comando in piu': ogni passo porta a una
// vista che lancia i suoi. L'ordine conta: prima i problemi gravi, poi le correzioni pronte, poi i risultati
// senza verdetto, poi i controlli vecchi, poi gli strumenti che mancano.
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::lingua::{inglese, it_en};

/// Quanti risultati senza verdetto fanno un passo «rivedi».
const DA_RIVEDERE: i64 = 5;
/// Dopo quanti giorni un controllo e' vecchio.
const GIORNI: i64 = 7;
/// Quanti passi al massimo.
const MASSIMO: usize = 3;

#[derive(Clone, Debug, PartialEq)]
pub struct Passo {
    pub titolo: String,
    pub dettaglio: String,
    pub bottone: String,
    /// gravi, correzioni, rivedi, verifica, strumenti
    pub azione: &'static str,
    /// Il progetto a cui porta (id), se e' uno solo.
    pub progetto: Option<String>,
    /// Il comando da copiare (strumenti).
    pub comando: String,
}

fn numero(p: &Value, chiave: &str) -> i64 {
    p.get(chiave).and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f.round() as i64))).unwrap_or(0)
}

fn testo(p: &Value, chiave: &str) -> String {
    p.get(chiave).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Il progetto con piu' `chiave` (almeno `minimo`); a parita', il primo (il piu' a rischio).
fn il_piu<'a>(progetti: &'a [Value], chiave: &str, minimo: i64) -> Option<(&'a Value, i64)> {
    let mut scelto: Option<(&Value, i64)> = None;
    for p in progetti {
        let n = numero(p, chiave);
        if n >= minimo && scelto.is_none_or(|(_, m)| n > m) {
            scelto = Some((p, n));
        }
    }
    scelto
}

/// I passi, dal piu' importante. `adesso` serve a dire quanto e' vecchio un controllo.
pub fn calcola(progetti: &[Value], adesso: DateTime<Utc>) -> Vec<Passo> {
    let en = inglese();
    let mut passi = vec![];

    // 1. i problemi gravi (gravita' high o critical fra quelli che contano: i «gravi» della scheda e della tabella)
    if let Some((p, n)) = il_piu(progetti, "serious", 1) {
        let nome = testo(p, "name");
        let altri: i64 = progetti.iter().map(|x| numero(x, "serious")).sum::<i64>() - n;
        let titolo = match (en, n) {
            // senza articolo davanti al numero («gli 82», «i 3»): il numero viene prima
            (false, 1) => format!("1 problema grave in {nome}: guardalo per primo"),
            (false, _) => format!("{n} problemi gravi in {nome}: guardali per primi"),
            (true, 1) => format!("1 serious problem in {nome}: look at it first"),
            (true, _) => format!("{n} serious problems in {nome}: look at them first"),
        };
        let mut dettaglio = it_en("Gravità alta o critica: sono i primi da capire e correggere.", "High or critical severity: understand and fix these first.").to_string();
        if altri > 0 {
            dettaglio.push(' ');
            dettaglio.push_str(&if en { format!("{altri} more in other projects.") } else { format!("Altri {altri} negli altri progetti.") });
        }
        passi.push(Passo { titolo, dettaglio, bottone: it_en("VEDI I GRAVI", "SEE THEM").into(), azione: "gravi",
                           progetto: Some(testo(p, "id")), comando: String::new() });
    }

    // 2. le correzioni automatiche pronte
    if let Some((p, n)) = il_piu(progetti, "fixable", 1) {
        let nome = testo(p, "name");
        let clone = testo(p, "source").starts_with("github:");
        let titolo = match (en, n) {
            (false, 1) => format!("TCV sistema da solo un problema di {nome}"),
            (false, _) => format!("TCV sistema da solo {n} problemi di {nome}"),
            (true, 1) => format!("TCV fixes one problem in {nome} by itself"),
            (true, _) => format!("TCV fixes {n} problems in {nome} by itself"),
        };
        let dettaglio = if clone {
            it_en("Le guardi riga per riga; si applicano nella tua copia del progetto (questa è la copia di TCV).",
                  "You check them line by line; apply them in your own copy of the project (this one is TCV's copy).")
        } else {
            it_en("Le guardi riga per riga e TCV le applica con un clic.", "You check them line by line and TCV applies them with one click.")
        };
        passi.push(Passo { titolo, dettaglio: dettaglio.into(), bottone: it_en("VEDI LE CORREZIONI", "SEE THE FIXES").into(),
                           azione: "correzioni", progetto: Some(testo(p, "id")), comando: String::new() });
    }

    // 3. tanti risultati senza verdetto: Claude li puo' rivedere
    if let Some((p, n)) = il_piu(progetti, "pending_review", DA_RIVEDERE) {
        let nome = testo(p, "name");
        let titolo = if en { format!("{n} findings in {nome} are waiting for a verdict") } else { format!("{n} risultati di {nome} aspettano un verdetto") };
        passi.push(Passo {
            titolo,
            dettaglio: it_en("Claude può rivederli per te: TCV prepara il prompt con i più urgenti.",
                             "Claude can review them for you: TCV prepares the prompt with the most urgent ones.").into(),
            bottone: it_en("PREPARA IL PROMPT", "PREPARE THE PROMPT").into(),
            azione: "rivedi", progetto: Some(testo(p, "id")), comando: String::new(),
        });
    }

    // 4. un progetto mai controllato (o col report rovinato), o controlli vecchi; il bottone fa il controllo
    let dettaglio_verifica = it_en("Il controllo scrive anche il report completo in PDF e in testo.", "The check also writes the full report as PDF and as text.");
    if let Some(p) = progetti.iter().find(|p| testo(p, "checked").is_empty()) {
        let nome = testo(p, "name");
        let rovinato = p.get("report_unreadable") == Some(&Value::Bool(true));
        passi.push(Passo {
            titolo: match (en, rovinato) {
                (false, false) => format!("{nome} non è mai stato controllato"),
                (true, false) => format!("{nome} has never been checked"),
                (false, true) => format!("Il report di {nome} è rovinato: va rifatto il controllo"),
                (true, true) => format!("The report of {nome} is damaged: the check must be done again"),
            },
            dettaglio: dettaglio_verifica.into(), bottone: it_en("CONTROLLA", "CHECK").into(),
            azione: "verifica", progetto: Some(testo(p, "id")), comando: String::new(),
        });
    } else {
        let vecchi: Vec<(&Value, i64)> = progetti.iter().filter_map(|p| {
            let t = DateTime::parse_from_rfc3339(&testo(p, "checked")).ok()?;
            let giorni = (adesso - t.with_timezone(&Utc)).num_days();
            (giorni >= GIORNI).then_some((p, giorni))
        }).collect();
        if let Some((p, giorni)) = vecchi.iter().max_by_key(|(_, g)| *g) {
            let (titolo, progetto) = if vecchi.len() == 1 {
                let nome = testo(p, "name");
                (if en { format!("{nome} was last checked {giorni} days ago") } else { format!("L'ultimo controllo di {nome} è di {giorni} giorni fa") },
                 Some(testo(p, "id")))
            } else {
                let k = vecchi.len();
                (if en { format!("{k} projects have not been checked for more than {GIORNI} days") } else { format!("{k} progetti non sono controllati da più di {GIORNI} giorni") },
                 None)
            };
            let bottone = if progetto.is_some() { it_en("CONTROLLA", "CHECK") } else { it_en("CONTROLLA TUTTI", "CHECK ALL") };
            passi.push(Passo { titolo, dettaglio: dettaglio_verifica.into(), bottone: bottone.into(),
                               azione: "verifica", progetto, comando: String::new() });
        }
    }

    // 5. strumenti utili che mancano e che TCV sa installare
    let mut strumenti: Vec<String> = vec![];
    for p in progetti {
        for s in p.get("installable").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            if !strumenti.iter().any(|x| x == s) {
                strumenti.push(s.to_string());
            }
        }
    }
    if !strumenti.is_empty() {
        let elenco = strumenti.join(", ");
        let comando = format!("tcv setup --only {}", strumenti.join(","));
        passi.push(Passo {
            titolo: if en { format!("Useful tools are missing: {elenco}") } else { format!("Mancano strumenti utili: {elenco}") },
            dettaglio: if en { format!("Install them once from the terminal: {comando}") } else { format!("Si installano una volta dal terminale: {comando}") },
            bottone: it_en("COPIA IL COMANDO", "COPY THE COMMAND").into(),
            azione: "strumenti", progetto: None, comando,
        });
    }

    passi.truncate(MASSIMO);
    passi
}

#[cfg(test)]
mod prove {
    use super::*;
    use serde_json::json;

    fn ora() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-25T12:00:00+00:00").unwrap().with_timezone(&Utc)
    }

    #[test]
    fn prima_i_gravi_poi_le_correzioni_poi_i_verdetti() {
        let progetti = vec![
            json!({"id": "a", "name": "A", "serious": 2, "fixable": 0, "pending_review": 40, "checked": "2026-12-24T10:00:00+00:00"}),
            json!({"id": "b", "name": "B", "serious": 3, "fixable": 4, "pending_review": 2, "source": "github:x/b", "checked": "2026-12-24T10:00:00+00:00"}),
        ];
        let p = calcola(&progetti, ora());
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].azione, p[0].progetto.as_deref()), ("gravi", Some("b")));
        assert_eq!(p[0].titolo, "3 problemi gravi in B: guardali per primi");
        assert!(p[0].dettaglio.ends_with("Altri 2 negli altri progetti."));
        assert_eq!((p[1].azione, p[1].progetto.as_deref()), ("correzioni", Some("b")));
        assert!(p[1].dettaglio.contains("tua copia"));
        assert_eq!((p[2].azione, p[2].progetto.as_deref()), ("rivedi", Some("a")));
    }

    #[test]
    fn a_parita_il_piu_a_rischio() {
        let progetti = vec![json!({"id": "a", "name": "A", "serious": 1}), json!({"id": "b", "name": "B", "serious": 1})];
        assert_eq!(calcola(&progetti, ora())[0].progetto.as_deref(), Some("a"));
    }

    #[test]
    fn controlli_vecchi_e_strumenti() {
        let progetti = vec![
            json!({"id": "a", "name": "A", "checked": "2026-12-01T10:00:00+00:00", "installable": ["lychee"]}),
            json!({"id": "b", "name": "B", "checked": "2026-12-24T10:00:00+00:00", "installable": ["lychee", "trivy"]}),
        ];
        let p = calcola(&progetti, ora());
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].azione, "verifica");
        assert_eq!(p[0].titolo, "L'ultimo controllo di A è di 24 giorni fa");
        assert_eq!(p[1].comando, "tcv setup --only lychee,trivy");
    }

    #[test]
    fn mai_controllato_e_niente_da_fare() {
        let p = calcola(&[json!({"id": "a", "name": "A", "checked": null})], ora());
        assert_eq!((p[0].azione, p[0].titolo.as_str(), p[0].bottone.as_str()), ("verifica", "A non è mai stato controllato", "CONTROLLA"));
        let p = calcola(&[json!({"id": "a", "name": "A", "checked": null, "report_unreadable": true})], ora());
        assert_eq!(p[0].titolo, "Il report di A è rovinato: va rifatto il controllo");
        assert!(calcola(&[json!({"id": "a", "name": "A", "checked": "2026-12-24T10:00:00+00:00", "pending_review": 4})], ora()).is_empty());
    }
}
