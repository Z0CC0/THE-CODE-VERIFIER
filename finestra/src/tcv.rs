// TCV DA QUI: la finestra non ha logica sua. Ogni dato e ogni azione sono un comando del registro di
// THE CODE VERIFIER (THE COMMAND), lanciato come lo lancerebbe una persona dal terminale:
//   - un'azione:   tcv exec <comando> --params '<json>' --json [--data <cartella>]
//   - le letture:  tcv run - --json [--data <cartella>]   (le righe dello script su stdin: una lettura
//                  dentro `run` non viene tagliata, e il testo resta intero)
//   - la versione: tcv status --json
// Si legge il JSON che stampa. Un rifiuto arriva su stderr come {"ok":false,"error":...}: la finestra
// lo mostra cosi' com'e'. Gli altri guasti (Python che non c'e', TCV spostato, una risposta che non e' JSON,
// un errore interno) diventano una frase per la persona, con cosa fare e il dettaglio tecnico dopo (`Errore`).
//
// QUALE TCV. In quest'ordine:
//   1. `--python <python.exe> --percorso <cartella>` sulla riga di comando (li scrive il collegamento
//      del menu Start fatto da `tcv finestra --menu-start`);
//   2. TCV_FINESTRA_PYTHON e TCV_FINESTRA_PERCORSO nell'ambiente (li mette `tcv finestra`);
//   3. il repository che contiene l'eseguibile (`finestra/target/release/` sta due cartelle sotto la
//      radice): il Python di `.venv`, o TCV_PYTHON, o `python`, con `src` nel PYTHONPATH, come `tcv.cmd`;
//   4. `tcv` nel PATH.
// Python parte con `-P`, come in `tcv.cmd`: la cartella corrente della finestra (quella da cui si e' lanciato
// `tcv finestra`, magari un progetto) non entra in sys.path, cosi' un `tcv/` o un `json.py` di quella cartella non
// si importa. Su Windows il figlio riceve anche NoDefaultCurrentDirectoryInExePath: i programmi che lancia non si
// cercano nella cartella corrente. E la sua cartella di lavoro e' una cartella di TCV (`cartella_neutra`), non
// quella della finestra: tcv legge `[generale] lingua` dal `.tcv.toml` della cartella corrente, e quello di un
// progetto da cui si e' aperta la finestra vincerebbe sulla lingua scelta nelle Impostazioni.
//
// QUANTO SI ASPETTA. Ogni comando ha un tempo massimo (`Attesa`: due minuti le letture, dieci le azioni; la
// verifica nessuno, perche' FERMA la interrompe): oltre, tcv si ferma e la finestra lo dice. Su Windows ogni tcv
// sta in un Job Object suo, dentro quello della finestra: FERMA e il tempo massimo fermano tcv con tutti i
// programmi che ha lanciato, e quando la finestra si chiude (anche se si blocca o la si chiude da Gestione
// attivita') Windows chiude tutti i tcv rimasti: nessun processo orfano.
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::lingua::{inglese, it_en};

/// Come si lancia tcv: il programma, gli argomenti che vengono prima del verbo, la cartella da mettere
/// in testa al PYTHONPATH.
#[derive(Clone, Debug)]
pub struct Tcv {
    pub programma: PathBuf,
    pub prima: Vec<String>,
    pub pythonpath: Option<PathBuf>,
}

static TCV: OnceLock<Tcv> = OnceLock::new();

/// Nessuna finestra di console per i processi lanciati da qui (Windows).
#[cfg(windows)]
const SENZA_CONSOLE: u32 = 0x0800_0000;

/// Quanto si aspetta al massimo una lettura (`tcv run`), un'azione (`tcv exec`) e la ricerca delle correzioni
/// (`fixes.list` chiede a GitHub e a Docker Hub).
pub const TEMPO_LETTURA: Duration = Duration::from_secs(120);
pub const TEMPO_AZIONE: Duration = Duration::from_secs(600);
pub const TEMPO_RETE: Duration = Duration::from_secs(300);

fn con_python(python: PathBuf, percorso: Option<PathBuf>) -> Tcv {
    Tcv { programma: python, prima: vec!["-P".into(), "-m".into(), "tcv.cli".into()], pythonpath: percorso }
}

/// Trova tcv (vedi in cima). `argomenti` e' la riga di comando della finestra.
pub fn trova(argomenti: &[String]) -> Tcv {
    let dopo = |nome: &str| argomenti.iter().position(|a| a == nome).and_then(|i| argomenti.get(i + 1)).cloned();
    if let Some(python) = dopo("--python") {
        return con_python(python.into(), dopo("--percorso").map(PathBuf::from));
    }
    let da_ambiente = |nome: &str| std::env::var(nome).ok().filter(|v| !v.is_empty());
    if let Some(python) = da_ambiente("TCV_FINESTRA_PYTHON") {
        return con_python(python.into(), da_ambiente("TCV_FINESTRA_PERCORSO").map(PathBuf::from));
    }
    if let Some(radice) = std::env::current_exe().ok().and_then(|e| {
        e.ancestors().skip(1).find(|c| c.join("src").join("tcv").join("cli.py").is_file()).map(Path::to_path_buf)
    }) {
        let venv = radice.join(".venv").join(if cfg!(windows) { "Scripts" } else { "bin" })
            .join(if cfg!(windows) { "python.exe" } else { "python" });
        let python = if venv.is_file() {
            venv
        } else if let Some(p) = da_ambiente("TCV_PYTHON") {
            PathBuf::from(p)
        } else {
            PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
        };
        return con_python(python, Some(radice.join("src")));
    }
    Tcv { programma: PathBuf::from("tcv"), prima: vec![], pythonpath: None }
}

pub fn imposta(t: Tcv) {
    let _ = TCV.set(t);
}

fn tcv() -> &'static Tcv {
    TCV.get_or_init(|| trova(&[]))
}

/// Cosa direbbe una persona per lanciare lo stesso tcv (per i dettagli dei messaggi).
fn descrizione_di(t: &Tcv) -> String {
    let mut s = t.programma.display().to_string();
    for a in &t.prima {
        s.push(' ');
        s.push_str(a);
    }
    if let Some(p) = &t.pythonpath {
        s.push_str(&format!(" (PYTHONPATH {})", p.display()));
    }
    s
}

// ---------------------------------------------------------------- gli errori, per una persona

/// Che genere di guasto: decide la frase e cosa fare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tipo {
    /// Il programma non si lancia: Python (o tcv) non c'e' dove la finestra lo cerca.
    NonParte,
    /// Python parte ma non trova TCV: il repository e' stato spostato o cancellato.
    SenzaTcv,
    /// Python piu' vecchio di 3.11 (non conosce -P).
    PythonVecchio,
    /// TCV non si carica: manca una libreria Python (ImportError).
    Libreria,
    /// TCV si e' fermato per un errore suo (Traceback).
    Guasto,
    /// TCV ha rifiutato il comando: il suo messaggio, cosi' com'e'.
    Rifiuto,
    /// La risposta non si legge (non e' JSON, o non e' quella che la finestra aspetta).
    Risposta,
    /// Non ha risposto entro il tempo massimo: fermato.
    Tempo,
    /// Fermato da chi usa la finestra (FERMA).
    Fermato,
    /// Uscito con un codice diverso da 0 senza dire niente.
    Uscita,
}

/// Un comando andato male: cosa e' successo e cosa fare nella lingua della finestra, poi il dettaglio tecnico (il
/// testo di Python, del sistema o di serde), che serve a chi deve capire il guasto.
#[derive(Clone, Debug, PartialEq)]
pub struct Errore {
    pub tipo: Tipo,
    pub frase: String,
    pub fare: String,
    pub dettaglio: String,
}

impl Errore {
    fn nuovo(tipo: Tipo, frase: impl Into<String>, fare: impl Into<String>, dettaglio: impl Into<String>) -> Self {
        Errore { tipo, frase: frase.into(), fare: fare.into(), dettaglio: dettaglio.into() }
    }

    /// TCV non si lancia proprio (Python o il repository non sono dove li cerca la finestra, o manca una libreria):
    /// nessun comando puo' andare, e la finestra lo dice al posto della lista dei progetti.
    pub fn non_parte(&self) -> bool {
        matches!(self.tipo, Tipo::NonParte | Tipo::SenzaTcv | Tipo::PythonVecchio | Tipo::Libreria)
    }

    /// Cosa e' successo e cosa fare, senza il dettaglio (per una riga sola).
    pub fn per_la_persona(&self) -> String {
        if self.fare.is_empty() { self.frase.clone() } else { format!("{} {}", self.frase, self.fare) }
    }

    fn rifiuto(messaggio: impl Into<String>) -> Self {
        Errore::nuovo(Tipo::Rifiuto, messaggio, "", "")
    }
}

impl fmt::Display for Errore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.per_la_persona())?;
        if !self.dettaglio.is_empty() {
            write!(f, "\n{}{}", it_en("Dettaglio: ", "Detail: "), self.dettaglio)?;
        }
        Ok(())
    }
}

impl From<Errore> for String {
    fn from(e: Errore) -> String {
        e.to_string()
    }
}

/// Cosa fare quando la finestra non trova Python o TCV (la cartella spostata, un altro Python).
fn fare_rifai_collegamento() -> &'static str {
    it_en(
        "Se hai spostato la cartella di TCV o cambiato Python, apri la finestra dal terminale con «tcv finestra» e rifai il collegamento del menu Start con «tcv finestra --menu-start»; se Python manca, installa Python 3.11 o più (README, «La finestra»).",
        "If you moved the TCV folder or changed Python, open the window from a terminal with «tcv finestra» and make the Start menu shortcut again with «tcv finestra --menu-start»; if Python is missing, install Python 3.11 or later (README, «The window»).",
    )
}

fn non_si_lancia(e: &std::io::Error, t: &Tcv) -> Errore {
    let programma = t.programma.display();
    let frase = if inglese() {
        format!("The window cannot start TCV: it cannot find or run «{programma}».")
    } else {
        format!("La finestra non riesce ad avviare TCV: non trova o non può lanciare «{programma}».")
    };
    Errore::nuovo(Tipo::NonParte, frase, fare_rifai_collegamento(), format!("{e} — {}", descrizione_di(t)))
}

fn risposta_illeggibile(e: &serde_json::Error, uscita: &str) -> Errore {
    let inizio: String = uscita.trim().chars().take(200).collect();
    let dettaglio = if inizio.is_empty() {
        format!("{e} ({})", it_en("risposta vuota", "empty answer"))
    } else {
        format!("{e}: {inizio}")
    };
    Errore::nuovo(
        Tipo::Risposta,
        it_en("TCV ha risposto in un modo che la finestra non capisce.", "TCV answered in a way the window does not understand."),
        it_en("Riprova; se succede ancora, ricostruisci la finestra con la stessa versione di TCV (README, «La finestra»).",
              "Try again; if it happens again, rebuild the window with the same version of TCV (README, «The window»)."),
        dettaglio,
    )
}

fn scaduto(massimo: Duration, cosa: &str) -> Errore {
    let s = massimo.as_secs();
    let frase = if inglese() {
        format!("TCV did not answer within {s} seconds, so the window stopped it.")
    } else {
        format!("TCV non ha risposto entro {s} secondi e la finestra l'ha fermato.")
    };
    Errore::nuovo(Tipo::Tempo, frase,
        it_en("Riprova; se succede ancora, controlla che la cartella del progetto si apra (un disco di rete staccato rallenta tutto).",
              "Try again; if it happens again, check that the project folder opens (an unplugged network drive slows everything down)."),
        cosa)
}

fn fermato(cosa: &str) -> Errore {
    Errore::nuovo(Tipo::Fermato, it_en("Fermato: TCV non ha finito il comando.", "Stopped: TCV did not finish the command."), "", cosa)
}

/// L'errore di un tcv uscito con un codice diverso da 0, dal suo stderr: la riga {"ok":false,"error":...} di
/// `--json` (senza il «line 1: » degli script di una riga sola) e' il messaggio di tcv, cosi' com'e'; gli altri
/// guasti diventano una frase per la persona, con l'ultima riga di Python come dettaglio.
pub fn errore(stderr: &str, codice: Option<i32>) -> Errore {
    for riga in stderr.lines() {
        let riga = riga.trim();
        if !riga.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(riga) {
            if v.get("ok") == Some(&Value::Bool(false)) {
                let testo = v.get("error").and_then(Value::as_str).unwrap_or(it_en("errore", "error")).to_string();
                return Errore::rifiuto(testo.strip_prefix("line 1: ").map(str::to_string).unwrap_or(testo));
            }
        }
    }
    let ultima = stderr.lines().rev().map(str::trim).find(|r| !r.is_empty() && !r.starts_with("skipped, written by"));
    if stderr.contains("No module named tcv") || stderr.contains("No module named 'tcv'") || stderr.contains("module specification for 'tcv") {
        return Errore::nuovo(Tipo::SenzaTcv,
            it_en("Python parte, ma non trova TCV: forse la cartella di TCV è stata spostata o cancellata.",
                  "Python starts, but it cannot find TCV: maybe the TCV folder was moved or deleted."),
            fare_rifai_collegamento(), ultima.unwrap_or_default());
    }
    if stderr.contains("Unknown option: -P") || stderr.contains("unknown option -P") || stderr.contains("unknown option: -P") {
        return Errore::nuovo(Tipo::PythonVecchio,
            it_en("Il Python che usa la finestra è troppo vecchio: TCV vuole Python 3.11 o più.",
                  "The Python the window uses is too old: TCV needs Python 3.11 or later."),
            it_en("Installa un Python più recente (o indicalo con TCV_PYTHON), poi riapri la finestra con «tcv finestra».",
                  "Install a newer Python (or point to it with TCV_PYTHON), then open the window again with «tcv finestra»."),
            ultima.unwrap_or_default());
    }
    match ultima {
        Some(r) if stderr.contains("Traceback") && (r.starts_with("ModuleNotFoundError") || r.starts_with("ImportError")) => {
            Errore::nuovo(Tipo::Libreria,
                it_en("TCV non parte: manca una libreria Python che gli serve.", "TCV does not start: a Python library it needs is missing."),
                it_en("Reinstalla TCV nel suo Python: dalla cartella di TCV «.venv\\Scripts\\python -m pip install -e \".[scanners]\"» (README, «Installazione»).",
                      "Install TCV again in its Python: from the TCV folder «.venv\\Scripts\\python -m pip install -e \".[scanners]\"» (README, «Installation»)."),
                r)
        }
        Some(r) if stderr.contains("Traceback") => Errore::nuovo(Tipo::Guasto,
            it_en("TCV si è fermato per un errore interno.", "TCV stopped because of an internal error."),
            it_en("Riprova; se succede ancora, copia il dettaglio qui sotto e segnalalo.", "Try again; if it happens again, copy the detail below and report it."),
            r),
        // un messaggio di tcv senza --json (per esempio un errore d'uso): e' gia' per la persona
        Some(r) => Errore::rifiuto(r),
        None => {
            let c = codice.map(|c| c.to_string()).unwrap_or("?".into());
            let frase = if inglese() {
                format!("TCV closed with code {c} without saying why.")
            } else {
                format!("TCV si è chiuso con il codice {c} senza dire perché.")
            };
            Errore::nuovo(Tipo::Uscita, frase,
                it_en("Riprova; se succede ancora, lancia lo stesso comando dal terminale per vedere il messaggio.",
                      "Try again; if it happens again, run the same command from a terminal to see the message."),
                "")
        }
    }
}

// ---------------------------------------------------------------- lanciare e aspettare

/// Un comando si puo' fermare (FERMA, «smetti di aspettare»): chi lo ferma e chi aspetta condividono questo.
#[derive(Clone, Debug, Default)]
pub struct Fermo(Arc<AtomicBool>);

impl Fermo {
    pub fn nuovo() -> Self {
        Self::default()
    }
    pub fn ferma(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn fermato(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Come aspettare un comando: il tempo massimo (None: senza limite, come la verifica, che si ferma con FERMA),
/// chi lo puo' fermare, e se lo ferma anche «smetti di aspettare» (il bottone che compare quando la finestra
/// aspetta da qualche secondo: tutte le letture e le azioni brevi, non la verifica).
#[derive(Clone, Debug)]
pub struct Attesa {
    pub massimo: Option<Duration>,
    pub fermo: Fermo,
    pub generale: bool,
}

impl Attesa {
    pub fn lettura() -> Self {
        Attesa { massimo: Some(TEMPO_LETTURA), fermo: Fermo::nuovo(), generale: true }
    }
    pub fn azione() -> Self {
        Attesa { massimo: Some(TEMPO_AZIONE), fermo: Fermo::nuovo(), generale: true }
    }
    /// Con un tempo massimo diverso.
    pub fn per(mut self, massimo: Duration) -> Self {
        self.massimo = Some(massimo);
        self
    }
}

/// I comandi in corso che «smetti di aspettare» ferma, con l'ora in cui sono partiti.
static IN_CORSO: Mutex<Vec<(u64, Instant, Fermo)>> = Mutex::new(Vec::new());
static NUMERO: AtomicU64 = AtomicU64::new(0);

/// Tiene un comando nella lista finche' non finisce.
struct InCorso(u64);

impl InCorso {
    fn segna(fermo: &Fermo) -> Self {
        let n = NUMERO.fetch_add(1, Ordering::SeqCst);
        IN_CORSO.lock().unwrap().push((n, Instant::now(), fermo.clone()));
        InCorso(n)
    }
}

impl Drop for InCorso {
    fn drop(&mut self) {
        IN_CORSO.lock().unwrap().retain(|(n, _, _)| *n != self.0);
    }
}

/// Da quanto aspetta il comando in corso piu' vecchio (la verifica non conta: ha il suo tempo e FERMA).
pub fn in_attesa_da() -> Option<Duration> {
    IN_CORSO.lock().unwrap().iter().map(|(_, da, _)| da.elapsed()).max()
}

/// «Smetti di aspettare»: ferma tutti i comandi in corso tranne la verifica. Dice quanti.
pub fn ferma_attese() -> usize {
    let lista = IN_CORSO.lock().unwrap();
    for (_, _, f) in lista.iter() {
        f.ferma();
    }
    lista.len()
}

/// La cartella di lavoro dei tcv lanciati: la cartella dei progetti di TCV (gia' la `--data` dei comandi dei
/// progetti), o se non c'e' ancora quella provvisoria del sistema. Mai la cartella da cui si e' aperta la finestra:
/// tcv legge la lingua anche dal `.tcv.toml` della cartella corrente (vedi in cima).
pub fn cartella_neutra() -> PathBuf {
    let c = crate::guarda::cartella_progetti();
    if c.is_dir() { c } else { std::env::temp_dir() }
}

/// Il PYTHONPATH del figlio: `cartella` in testa, poi quelle che c'erano, senza le voci vuote (una voce
/// vuota, per esempio un `;` in fondo, rimetterebbe la cartella corrente in sys.path anche con `-P`).
fn pythonpath(cartella: &Path, esistente: Option<std::ffi::OsString>) -> Option<std::ffi::OsString> {
    let mut cartelle = vec![cartella.to_path_buf()];
    if let Some(prima) = esistente {
        cartelle.extend(std::env::split_paths(&prima).filter(|c| !c.as_os_str().is_empty()));
    }
    std::env::join_paths(cartelle).ok()
}

/// Il comando che lancia tcv con questi argomenti (senza stdin, stdout e stderr), nella cartella neutra.
fn comando(t: &Tcv, argomenti: &[String]) -> Command {
    let mut c = Command::new(&t.programma);
    c.args(&t.prima).args(argomenti);
    c.env("PYTHONUTF8", "1").env("TCV_TERMINALE", "1");
    c.current_dir(cartella_neutra());
    #[cfg(windows)]
    c.env("NoDefaultCurrentDirectoryInExePath", "1");
    if let Some(p) = &t.pythonpath {
        if let Some(unito) = pythonpath(p, std::env::var_os("PYTHONPATH")) {
            c.env("PYTHONPATH", unito);
        }
    }
    c
}

/// Legge stdout o stderr di un figlio su un filo a parte, un pezzo alla volta (cosi' quello che e' arrivato si
/// prende anche se un nipote tiene il tubo aperto); il canale dice quando e' finito.
fn raccogli(mut tubo: impl Read + Send + 'static) -> (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>) {
    let dentro = Arc::new(Mutex::new(Vec::new()));
    let (fine, finito) = mpsc::channel();
    let d = dentro.clone();
    std::thread::spawn(move || {
        let mut pezzo = [0u8; 16 * 1024];
        loop {
            match tubo.read(&mut pezzo) {
                Ok(0) | Err(_) => break,
                Ok(n) => d.lock().unwrap().extend_from_slice(&pezzo[..n]),
            }
        }
        let _ = fine.send(());
    });
    (dentro, finito)
}

fn testo(b: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&b.lock().unwrap()).into_owned()
}

/// Ferma un figlio con tutto cio' che ha lanciato.
fn chiudi(figlio: &mut Child, lavoro: &Option<lavoro::Lavoro>) {
    if let Some(l) = lavoro {
        l.ferma();
    }
    #[cfg(unix)]
    {
        // il suo gruppo di processi (process_group(0) al lancio): anche i programmi che ha lanciato
        let _ = Command::new("kill").args(["-KILL", &format!("-{}", figlio.id())]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = figlio.kill();
    let _ = figlio.wait();
}

/// Lancia tcv con questi argomenti (e, se c'e', questo ingresso su stdin), e aspetta come dice `attesa`.
/// Restituisce lo stdout se tcv esce con 0, altrimenti l'errore. `cosa` dice il comando nei messaggi.
fn lancia(t: &Tcv, argomenti: &[String], ingresso: Option<String>, attesa: &Attesa, cosa: &str) -> Result<String, Errore> {
    let mut c = comando(t, argomenti);
    c.stdin(if ingresso.is_some() { Stdio::piped() } else { Stdio::null() });
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(SENZA_CONSOLE);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    let mut figlio = c.spawn().map_err(|e| non_si_lancia(&e, t))?;
    let lavoro = lavoro::per(&figlio);
    let _in_corso = attesa.generale.then(|| InCorso::segna(&attesa.fermo));
    if let Some(testo) = ingresso {
        if let Some(mut stdin) = figlio.stdin.take() {
            // scritto da un filo a parte: con uno script lungo stdin e stdout si riempirebbero a vicenda
            std::thread::spawn(move || {
                let _ = stdin.write_all(testo.as_bytes());
            });
        }
    }
    let (uscita, fine_uscita) = raccogli(figlio.stdout.take().expect("stdout"));
    let (errori, fine_errori) = raccogli(figlio.stderr.take().expect("stderr"));
    let partito = Instant::now();
    let stato = loop {
        match figlio.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => {
                chiudi(&mut figlio, &lavoro);
                return Err(Errore::nuovo(Tipo::Uscita, it_en("La finestra ha perso il contatto con TCV.", "The window lost track of TCV."), "", format!("{e}")));
            }
        }
        if attesa.fermo.fermato() {
            chiudi(&mut figlio, &lavoro);
            return Err(fermato(cosa));
        }
        if attesa.massimo.is_some_and(|m| partito.elapsed() >= m) {
            chiudi(&mut figlio, &lavoro);
            return Err(scaduto(attesa.massimo.unwrap_or_default(), cosa));
        }
        // i comandi brevi tornano subito; quelli lunghi non svegliano la finestra cento volte al secondo
        std::thread::sleep(Duration::from_millis(if partito.elapsed() < Duration::from_secs(2) { 10 } else { 50 }));
    };
    // tcv e' uscito: un programma lanciato da lui che tenesse aperti i tubi non deve far aspettare per sempre
    let aspetta = |r: &mpsc::Receiver<()>| r.recv_timeout(Duration::from_secs(5)).is_ok();
    if !(aspetta(&fine_uscita) && aspetta(&fine_errori)) {
        if let Some(l) = &lavoro {
            l.ferma();
        }
        let _ = fine_uscita.recv_timeout(Duration::from_secs(2));
        let _ = fine_errori.recv_timeout(Duration::from_secs(2));
    }
    let stdout = testo(&uscita);
    if stato.success() {
        return Ok(stdout);
    }
    let mut e = errore(&testo(&errori), stato.code());
    if matches!(e.tipo, Tipo::SenzaTcv | Tipo::PythonVecchio) {
        e.dettaglio = format!("{} — {}", e.dettaglio, descrizione_di(t));
    }
    Err(e)
}

/// Il JSON di una risposta, o l'errore per la persona.
fn json_di(uscita: &str) -> Result<Value, Errore> {
    serde_json::from_str(uscita.trim()).map_err(|e| risposta_illeggibile(&e, uscita))
}

fn con_dati(mut argomenti: Vec<String>, dati: Option<&Path>) -> Vec<String> {
    if let Some(d) = dati {
        argomenti.push("--data".into());
        argomenti.push(d.display().to_string());
    }
    argomenti
}

/// Un'azione: `tcv exec <comando> --params <json> --json`. Restituisce l'oggetto {"id","ok","ids","data","text"}.
pub fn esegui(comando: &str, parametri: Value, dati: Option<&Path>) -> Result<Value, Errore> {
    esegui_con(comando, parametri, dati, &Attesa::azione())
}

/// Come `esegui`, aspettando come dice `attesa` (la verifica: senza tempo massimo, fermata da FERMA).
pub fn esegui_con(comando: &str, parametri: Value, dati: Option<&Path>, attesa: &Attesa) -> Result<Value, Errore> {
    let mut argomenti = vec!["exec".to_string(), comando.to_string(), "--json".into()];
    if parametri.as_object().is_some_and(|o| !o.is_empty()) {
        argomenti.push("--params".into());
        argomenti.push(parametri.to_string());
    }
    let uscita = lancia(tcv(), &con_dati(argomenti, dati), None, attesa, &format!("tcv exec {comando}"))?;
    json_di(&uscita)
}

/// Una o piu' letture nello stesso processo: `tcv run - --json`. Restituisce un oggetto
/// {"id","ok","ids","data","text"} per riga, nello stesso ordine.
pub fn leggi(righe: &[(&str, Value)], dati: Option<&Path>) -> Result<Vec<Value>, Errore> {
    leggi_con(righe, dati, &Attesa::lettura())
}

/// Come `leggi`, aspettando come dice `attesa`.
pub fn leggi_con(righe: &[(&str, Value)], dati: Option<&Path>, attesa: &Attesa) -> Result<Vec<Value>, Errore> {
    let mut script = String::new();
    for (comando, parametri) in righe {
        script.push_str(&json!({"id": comando, "params": parametri}).to_string());
        script.push('\n');
    }
    let nomi: Vec<&str> = righe.iter().map(|(c, _)| *c).collect();
    let uscita = lancia(tcv(), &con_dati(vec!["run".into(), "-".into(), "--json".into()], dati), Some(script), attesa,
                        &format!("tcv run: {}", nomi.join(", ")))?;
    match json_di(&uscita)? {
        Value::Array(v) => Ok(v),
        altro => {
            let mut e = risposta_illeggibile(&serde_json::from_str::<Vec<Value>>("{}").unwrap_err(), &altro.to_string());
            e.dettaglio = format!("{}: {}", it_en("non è una lista", "not a list"), altro.to_string().chars().take(200).collect::<String>());
            Err(e)
        }
    }
}

/// `tcv status --json` su una cartella qualsiasi: serve la versione.
pub fn stato(dati: &Path) -> Result<Value, Errore> {
    let uscita = lancia(tcv(), &con_dati(vec!["status".into(), "--json".into()], Some(dati)), None, &Attesa::lettura(), "tcv status")?;
    json_di(&uscita)
}

// ---------------------------------------------------------------- i Job Object (Windows)

/// Su Windows ogni tcv lanciato entra in due Job Object: quello della finestra, che chiude tutto cio' che contiene
/// quando la finestra si chiude (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: l'ultima maniglia la chiude il sistema anche
/// se la finestra si blocca o viene fermata), e uno suo, dentro il primo, per fermare lui e i programmi che ha
/// lanciato (FERMA, il tempo massimo). Il lavoro suo non chiude niente quando si chiude: un programma che tcv lascia
/// acceso resta fino alla chiusura della finestra, come dal terminale.
#[cfg(windows)]
mod lavoro {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    pub struct Lavoro(HANDLE);

    // SAFETY: una maniglia di un Job Object si usa da qualsiasi filo (le funzioni del kernel sono sicure in parallelo).
    unsafe impl Send for Lavoro {}
    unsafe impl Sync for Lavoro {}

    impl Lavoro {
        fn nuovo(chiude_alla_fine: bool) -> Option<Lavoro> {
            // SAFETY: argomenti nulli = sicurezza predefinita e senza nome; la maniglia si controlla e si chiude in Drop.
            let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if h.is_null() {
                return None;
            }
            let lavoro = Lavoro(h);
            if chiude_alla_fine {
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                // SAFETY: la struttura e' quella che JobObjectExtendedLimitInformation vuole, con la sua misura.
                let fatto = unsafe {
                    SetInformationJobObject(h, JobObjectExtendedLimitInformation, &info as *const _ as *const core::ffi::c_void,
                                            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32)
                };
                if fatto == 0 {
                    return None;
                }
            }
            Some(lavoro)
        }

        fn prendi(&self, figlio: &Child) -> bool {
            // SAFETY: la maniglia del processo e' valida finche' esiste `figlio`.
            unsafe { AssignProcessToJobObject(self.0, figlio.as_raw_handle() as HANDLE) != 0 }
        }

        /// Ferma tutti i processi del lavoro.
        pub fn ferma(&self) {
            // SAFETY: maniglia valida (chiusa solo in Drop).
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Lavoro {
        fn drop(&mut self) {
            // SAFETY: la maniglia e' nostra e si chiude una volta sola.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Il lavoro di tutta la finestra: non si chiude mai da qui, lo chiude Windows quando la finestra finisce.
    fn della_finestra() -> Option<&'static Lavoro> {
        static L: OnceLock<Option<Lavoro>> = OnceLock::new();
        L.get_or_init(|| Lavoro::nuovo(true)).as_ref()
    }

    /// Lega un tcv appena lanciato alla finestra e gli da' un lavoro suo. None se Windows non lo permette (la
    /// finestra funziona lo stesso, solo senza questa protezione).
    pub fn per(figlio: &Child) -> Option<Lavoro> {
        if let Some(f) = della_finestra() {
            f.prendi(figlio);
        }
        let suo = Lavoro::nuovo(false)?;
        suo.prendi(figlio).then_some(suo)
    }
}

/// Fuori da Windows non ci sono Job Object: si ferma il gruppo di processi di tcv (vedi `chiudi`).
#[cfg(not(windows))]
mod lavoro {
    pub struct Lavoro;

    impl Lavoro {
        pub fn ferma(&self) {}
    }

    pub fn per(_figlio: &std::process::Child) -> Option<Lavoro> {
        None
    }
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn l_errore_di_un_rifiuto_e_il_messaggio_di_tcv() {
        let e = errore("{\"ok\":false,\"error\":\"line 1: verdicts.add: reason: given \\\"\\\", accepted: un motivo non vuoto\",\"line\":1,\"param\":\"reason\"}\n", Some(1));
        assert_eq!(e.tipo, Tipo::Rifiuto);
        assert_eq!(e.to_string(), "verdicts.add: reason: given \"\", accepted: un motivo non vuoto");
    }

    #[test]
    fn un_guasto_e_una_frase_con_il_dettaglio_dopo() {
        let e = errore("Traceback (most recent call last):\n  File \"x\"\nValueError: rotto\n", Some(1));
        assert_eq!(e.tipo, Tipo::Guasto);
        assert!(e.frase.starts_with("TCV si è fermato per un errore interno"), "{e}");
        assert_eq!(e.dettaglio, "ValueError: rotto");
        let testo = e.to_string();
        assert!(testo.ends_with("\nDettaglio: ValueError: rotto"), "{testo}");
        assert!(!testo.starts_with("ValueError"), "{testo}");
    }

    #[test]
    fn una_libreria_mancante_dice_come_reinstallare() {
        let e = errore("Traceback (most recent call last):\n  File \"x\"\nModuleNotFoundError: No module named 'tomli_w'\n", Some(1));
        assert_eq!(e.tipo, Tipo::Libreria);
        assert!(e.non_parte());
        assert!(e.fare.contains("pip install -e"), "{e}");
        assert_eq!(e.dettaglio, "ModuleNotFoundError: No module named 'tomli_w'");
    }

    #[test]
    fn il_repository_spostato_dice_di_rifare_il_collegamento() {
        let e = errore("C:\\py\\python.exe: Error while finding module specification for 'tcv.cli' (ModuleNotFoundError: No module named 'tcv')\n", Some(1));
        assert_eq!(e.tipo, Tipo::SenzaTcv);
        assert!(e.non_parte());
        assert!(e.fare.contains("tcv finestra --menu-start"), "{e}");
        let vecchio = errore("Unknown option: -P\nusage: python [option] ...\n", Some(2));
        assert_eq!(vecchio.tipo, Tipo::PythonVecchio);
    }

    #[test]
    fn senza_niente_dice_il_codice() {
        let e = errore("", Some(3));
        assert_eq!(e.tipo, Tipo::Uscita);
        assert!(e.frase.contains("codice 3"), "{e}");
    }

    #[test]
    fn una_risposta_che_non_e_json_non_mostra_serde_per_primo() {
        let e = json_di("<html>non e' json\n").unwrap_err();
        assert_eq!(e.tipo, Tipo::Risposta);
        assert!(e.frase.starts_with("TCV ha risposto in un modo"), "{e}");
        assert!(e.dettaglio.starts_with("expected value at line 1 column 1: <html>"), "{}", e.dettaglio);
        let vuota = json_di("").unwrap_err();
        assert!(vuota.dettaglio.contains("risposta vuota"), "{}", vuota.dettaglio);
    }

    #[test]
    fn un_programma_che_non_c_e_e_una_frase_non_os_error() {
        let t = Tcv { programma: PathBuf::from("Z:\\non\\c-e\\python-finto.exe"), prima: vec![], pythonpath: None };
        let e = lancia(&t, &["status".into()], None, &Attesa::lettura(), "tcv status").unwrap_err();
        assert_eq!(e.tipo, Tipo::NonParte);
        assert!(e.non_parte());
        assert!(e.frase.contains("python-finto.exe"), "{e}");
        assert!(!e.frase.contains("os error"), "{e}");
        assert!(e.dettaglio.contains("os error"), "{}", e.dettaglio);
    }

    #[test]
    fn python_parte_con_meno_p_e_senza_la_cartella_corrente() {
        let t = con_python(PathBuf::from("python"), Some(PathBuf::from("C:/tcv/src")));
        let c = comando(&t, &["status".to_string()]);
        let argomenti: Vec<_> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(argomenti, ["-P", "-m", "tcv.cli", "status"]);
        let ambiente: Vec<_> = c.get_envs().filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_os_string()))).collect();
        let variabile = ambiente.iter().find(|(k, _)| k == "NoDefaultCurrentDirectoryInExePath");
        if cfg!(windows) {
            assert_eq!(variabile.map(|(_, v)| v.to_string_lossy().into_owned()), Some("1".to_string()));
        }
    }

    /// Punto 7: i tcv lanciati non ereditano la cartella di lavoro della finestra (un `.tcv.toml` li' cambierebbe la
    /// lingua): partono nella cartella dei progetti di TCV, o in quella provvisoria.
    #[test]
    fn i_tcv_lanciati_non_partono_nella_cartella_della_finestra() {
        let t = con_python(PathBuf::from("python"), None);
        let c = comando(&t, &["status".to_string()]);
        let cartella = c.get_current_dir().map(Path::to_path_buf);
        assert_eq!(cartella, Some(cartella_neutra()));
        assert_ne!(cartella, std::env::current_dir().ok());
    }

    #[test]
    fn il_pythonpath_non_ha_voci_vuote() {
        let sep = if cfg!(windows) { ";" } else { ":" };
        let unito = pythonpath(Path::new("/tcv/src"), Some(format!("/altro{sep}{sep}").into())).unwrap();
        let voci: Vec<_> = std::env::split_paths(&unito).collect();
        assert_eq!(voci, [PathBuf::from("/tcv/src"), PathBuf::from("/altro")]);
    }

    /// Il Python per i collaudi dal vivo: TCV_PYTHON, o `python` nel PATH. None se non parte.
    fn python_di_prova() -> Option<String> {
        let python = std::env::var("TCV_PYTHON").ok().filter(|p| !p.is_empty()).unwrap_or_else(|| "python".into());
        Command::new(&python).arg("--version").output().ok().filter(|o| o.status.success()).map(|_| python)
    }

    /// Dal vivo: lanciato da una cartella che ha un suo pacchetto `tcv`, la finestra usa quello vero.
    /// Serve un Python 3.11 o piu' (TCV_PYTHON, o `python` nel PATH): senza, il collaudo non fa niente.
    #[test]
    fn un_pacchetto_tcv_nella_cartella_corrente_non_si_importa() {
        let Some(python) = python_di_prova() else {
            eprintln!("salto: Python non parte");
            return;
        };
        let radice = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
        let cartella = std::env::temp_dir().join(format!("tcv-finestra-prova-{}", std::process::id()));
        let finto = cartella.join("tcv");
        std::fs::create_dir_all(&finto).unwrap();
        std::fs::write(finto.join("__init__.py"), "").unwrap();
        std::fs::write(finto.join("cli.py"), "print('PACCHETTO DEL PROGETTO')\n").unwrap();
        let t = con_python(PathBuf::from(&python), Some(radice.join("src")));
        let uscita = comando(&t, &["--version".to_string()]).current_dir(&cartella).output();
        let _ = std::fs::remove_dir_all(&cartella);
        let Ok(uscita) = uscita else {
            eprintln!("salto: {python} non parte");
            return;
        };
        let testo = String::from_utf8_lossy(&uscita.stdout).into_owned() + &String::from_utf8_lossy(&uscita.stderr);
        if testo.contains("Unknown option") || testo.contains("unknown option") {
            eprintln!("salto: {python} e' piu' vecchio di 3.11");
            return;
        }
        assert!(!testo.contains("PACCHETTO DEL PROGETTO"), "{testo}");
        assert!(testo.starts_with("tcv "), "{testo}");
    }

    /// Un «tcv» finto: Python con uno script che lancia un nipote (scrive il suo pid in `pid.txt`) e poi dorme.
    /// Restituisce il Tcv, la cartella e il file del pid.
    fn tcv_appeso(python: &str, nome: &str) -> (Tcv, PathBuf, PathBuf) {
        let cartella = std::env::temp_dir().join(format!("tcv-finestra-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cartella);
        std::fs::create_dir_all(&cartella).unwrap();
        let pid = cartella.join("pid.txt");
        let script = cartella.join("appeso.py");
        std::fs::write(&script, format!(
            "import subprocess, sys, time\n\
             n = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n\
             open(r'{}', 'w').write(str(n.pid))\n\
             time.sleep(120)\n", pid.display())).unwrap();
        (Tcv { programma: PathBuf::from(python), prima: vec![script.display().to_string()], pythonpath: None }, cartella, pid)
    }

    /// Il processo `pid` e' ancora vivo?
    #[cfg(windows)]
    fn vivo(pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: OpenProcess restituisce nullo o una maniglia che si chiude qui sotto.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut codice = 0u32;
            let ok = GetExitCodeProcess(h, &mut codice) != 0;
            CloseHandle(h);
            ok && codice == STILL_ACTIVE as u32
        }
    }

    fn pid_scritto(pid: &Path) -> u32 {
        let fine = Instant::now() + Duration::from_secs(20);
        while Instant::now() < fine {
            if let Some(n) = std::fs::read_to_string(pid).ok().and_then(|t| t.trim().parse().ok()) {
                return n;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("il nipote non ha scritto il suo pid");
    }

    /// Punto 6: un tcv che non risponde si ferma al tempo massimo, con un messaggio chiaro, e con lui i programmi che
    /// ha lanciato (Job Object). Prima della 1.1.7 la finestra aspettava per sempre.
    #[cfg(windows)]
    #[test]
    fn un_tcv_appeso_si_ferma_al_tempo_massimo_con_i_suoi_figli() {
        let Some(python) = python_di_prova() else {
            eprintln!("salto: Python non parte");
            return;
        };
        let (t, cartella, pid) = tcv_appeso(&python, "tempo");
        let partito = Instant::now();
        // fuori dall'elenco delle attese (generale: false): l'altro collaudo, in parallelo, le ferma tutte
        let attesa = Attesa { massimo: Some(Duration::from_secs(4)), fermo: Fermo::nuovo(), generale: false };
        let e = lancia(&t, &[], None, &attesa, "tcv run: projects.list").unwrap_err();
        let durata = partito.elapsed();
        assert_eq!(e.tipo, Tipo::Tempo, "{e}");
        assert!(e.frase.contains("4 secondi"), "{e}");
        assert!(durata < Duration::from_secs(20), "{durata:?}");
        let nipote = pid_scritto(&pid);
        std::thread::sleep(Duration::from_millis(300));
        assert!(!vivo(nipote), "il programma lanciato da tcv e' rimasto acceso");
        let _ = std::fs::remove_dir_all(&cartella);
    }

    /// Punto 6: FERMA ferma subito il comando in corso (non alla fine), con i programmi che ha lanciato; «smetti di
    /// aspettare» ferma i comandi in corso e dice da quanto aspettavano.
    #[cfg(windows)]
    #[test]
    fn fermare_un_comando_lo_chiude_subito_con_i_suoi_figli() {
        let Some(python) = python_di_prova() else {
            eprintln!("salto: Python non parte");
            return;
        };
        let (t, cartella, pid) = tcv_appeso(&python, "ferma");
        let attesa = Attesa { massimo: None, fermo: Fermo::nuovo(), generale: false };
        let fermo = attesa.fermo.clone();
        let filo = std::thread::spawn(move || lancia(&t, &[], None, &attesa, "tcv exec projects.verify"));
        let nipote = pid_scritto(&pid);
        assert!(vivo(nipote));
        let premuto = Instant::now();
        fermo.ferma();
        let e = filo.join().unwrap().unwrap_err();
        assert_eq!(e.tipo, Tipo::Fermato, "{e}");
        assert!(premuto.elapsed() < Duration::from_secs(5), "{:?}", premuto.elapsed());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!vivo(nipote), "il programma lanciato da tcv e' rimasto acceso");
        let _ = std::fs::remove_dir_all(&cartella);

        // «smetti di aspettare»: una lettura in corso compare in in_attesa_da e si ferma
        let (t, cartella, pid) = tcv_appeso(&python, "attese");
        let filo = std::thread::spawn(move || lancia(&t, &[], None, &Attesa::lettura(), "tcv run: summary.read"));
        pid_scritto(&pid);
        assert!(in_attesa_da().is_some());
        assert!(ferma_attese() >= 1);
        let e = filo.join().unwrap().unwrap_err();
        assert_eq!(e.tipo, Tipo::Fermato, "{e}");
        let _ = std::fs::remove_dir_all(&cartella);
    }
}
