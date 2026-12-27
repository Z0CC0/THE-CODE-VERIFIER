// THE CODE VERIFIER — la finestra (Slint).
//
// Si apre con `tcv finestra`. Non ha logica sua: ogni dato e ogni azione sono un comando del registro di
// tcv (THE COMMAND), lanciato come dal terminale (`src/tcv.rs`); la tabella dei bottoni e' in
// `src/bottoni.rs`. Cosi' la finestra e il terminale fanno esattamente la stessa cosa.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;

use slint::Model;

use slint::ComponentHandle;

#[cfg(not(test))]
slint::include_modules!();
// i collaudi dei clic e dei tasti (src/collaudi_ui.rs) cercano gli elementi: la stessa interfaccia, compilata con le
// informazioni di prova di Slint (build.rs); l'eseguibile vero non le porta
#[cfg(test)]
include!(concat!(env!("OUT_DIR"), "/principale_prova.rs"));

mod bottoni;
#[cfg(test)]
mod collaudi_chiavi;
#[cfg(test)]
mod collaudi_tastiera;
#[cfg(test)]
mod collaudi_ui;
mod consigli;
mod documenti;
mod foto;
mod guarda;
mod lingua;
mod prompt;
mod tcv;
mod testo;
mod viste;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let argomenti: Vec<String> = std::env::args().collect();
    let dopo = |nome: &str| argomenti.iter().position(|a| a == nome).and_then(|i| argomenti.get(i + 1)).cloned();
    tcv::imposta(tcv::trova(&argomenti));
    // il disegno su processore, come THE QUANT: pochi megabyte, e niente scheda video occupata a finestra ferma
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-skia-software");
    }
    // LA LINGUA DI PARTENZA: TCV_LANG o quella data da `tcv finestra`; se no la preferenza salvata
    // (preferences.read), aspettata al massimo un secondo e mezzo per non mostrare un attimo l'altra lingua
    let preferenza = lingua::di_partenza().is_none().then(|| {
        let (manda, ricevi) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = manda.send(viste::lingua_salvata()); });
        ricevi
    });
    let ui = Principale::new()?;
    let iniziale = match preferenza {
        Some(ricevi) => ricevi.recv_timeout(Duration::from_millis(1500)).ok().flatten(),
        None => lingua::di_partenza().map(str::to_string),
    };
    lingua::imposta(iniziale.as_deref().unwrap_or("it"));
    // la «Dimensione testo» di Windows (o `--testo <percentuale>` per le prove), prima di disegnare
    testo::imposta(&ui, &argomenti);
    viste::collega(&ui);
    let stato = ui.global::<Stato>();
    stato.on_chiudi(|| { let _ = slint::quit_event_loop(); });
    if let Some(v) = dopo("--vista") {
        stato.set_vista(v.into());
    }
    // PROVE: `--aggiungi <percorso>` apre «Aggiungi una cartella» con quel percorso e preme AGGIUNGI (con un
    // percorso sbagliato la foto mostra il rifiuto di tcv dentro il dialogo)
    if let Some(c) = dopo("--aggiungi") {
        let sc = ui.global::<StatoControlla>();
        sc.set_cartella(c.into());
        sc.set_chiede_cartella(true);
        viste::aggiungi_cartella(&ui);
    }

    // la versione (e se tcv si lancia davvero: se no Controlla dice cosa e' successo e cosa fare)
    let debole = ui.as_weak();
    std::thread::spawn(move || {
        let esito = tcv::stato(&tcv::cartella_neutra());
        let _ = debole.upgrade_in_event_loop(move |ui| {
            let st = ui.global::<Stato>();
            match esito {
                Ok(v) => st.set_versione(v.get("version").and_then(|x| x.as_str()).unwrap_or("").into()),
                Err(e) if e.non_parte() => viste::mostra_guasto(&ui, Some(&e)),
                Err(e) => st.set_guasto(e.per_la_persona().into()),
            }
        });
    });
    // PROVE: `--esperta on|off` accende o spegne la vista esperta solo per questa finestra (le preferenze della
    // persona non cambiano)
    if let Some(e) = dopo("--esperta") {
        let accesa = matches!(e.as_str(), "on" | "1" | "true" | "si");
        viste::forza_esperta(accesa);
        stato.set_esperta(accesa);
    }
    viste::rileggi(&ui);
    // PROVE: `--progetto <nome>` sceglie un progetto appena i progetti sono letti; `--cerca` apre le correzioni
    // automatiche e le cerca (il bottone CORREZIONI AUTOMATICHE), `--verifica` lo controlla (il bottone CONTROLLA),
    // `--tutti` li controlla tutti; `--gruppo gravi|security|bugs|deps|complexity` apre i Problemi con quel gruppo;
    // `--prompt <richiesta>` apre il Prompt con quella richiesta e `--copia` lo copia negli appunti (il bottone
    // COPIA); `--chiedi explain|fix_one|review` e' CHIEDI A CLAUDE sul problema aperto nei Problemi;
    // `--lingua auto|it|en` sceglie la lingua nelle Impostazioni (preferences.change: usare un TCV_HOME di prova)
    let scelta = slint::Timer::default();
    if let Some(nome) = dopo("--progetto") {
        let debole = ui.as_weak();
        let cerca = argomenti.iter().any(|a| a == "--cerca");
        let verifica = argomenti.iter().any(|a| a == "--verifica");
        let tutti = argomenti.iter().any(|a| a == "--tutti");
        let gruppo = dopo("--gruppo");
        let attivita = dopo("--prompt");
        let copia = argomenti.iter().any(|a| a == "--copia");
        let chiedi = dopo("--chiedi");
        let lingua_chiesta = dopo("--lingua");
        let fatto = std::cell::Cell::new(false);
        // poi, a ogni giro: CHIEDI A CLAUDE quando il problema e' aperto, COPIA quando il prompt e' pronto
        let da_chiedere = std::cell::RefCell::new(chiedi);
        let da_preparare = std::cell::RefCell::new(attivita);
        let da_copiare = std::cell::Cell::new(copia);
        scelta.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
            let Some(ui) = debole.upgrade() else { return };
            let st = ui.global::<Stato>();
            if !fatto.get() {
                if st.get_caricando() || st.get_nomi().row_count() == 0 {
                    return;
                }
                fatto.set(true);
                let nomi = st.get_nomi();
                if let Some(i) = (0..nomi.row_count()).find(|i| nomi.row_data(*i).is_some_and(|n| n.eq_ignore_ascii_case(&nome))) {
                    viste::scegli(&ui, i as i32);
                    if cerca {
                        viste::apri_correzioni(&ui);
                    }
                    if let Some(g) = &gruppo {
                        viste::vedi_problemi(&ui, g, None);
                    }
                    if verifica || tutti {
                        ui.global::<StatoVerifica>().set_modo(if tutti { 0 } else { 1 });
                        viste::verifica(&ui);
                    }
                    if let Some(l) = &lingua_chiesta {
                        viste::cambia_lingua(&ui, match l.as_str() { "it" => 1, "en" => 2, _ => 0 });
                    }
                }
                return;
            }
            // dai Problemi si aspetta il problema aperto: le richieste che lo vogliono lo trovano gia' scritto
            let aperto = ui.global::<StatoRisultati>().get_dettaglio() && viste::occupati() == 0;
            let pronto = st.get_vista() != "problemi" || aperto;
            if pronto && da_preparare.borrow().is_some() {
                if let Some(a) = da_preparare.borrow_mut().take() {
                    prompt::apri_con(&ui, &a, None, &[]);
                }
            }
            if aperto && da_chiedere.borrow().is_some() {
                if let Some(q) = da_chiedere.borrow_mut().take() {
                    viste::chiedi_a_claude(&ui, &q);
                }
            }
            let pr = ui.global::<StatoPrompt>();
            if da_copiare.get() && da_chiedere.borrow().is_none() && !pr.get_testo().is_empty() && !pr.get_costruendo() {
                da_copiare.set(false);
                pr.set_copia_richiesta(pr.get_copia_richiesta() + 1);
            }
        });
    }

    // PROVE: `--tab <n>` preme Tab n volte quando la finestra ha finito di leggere (progetti letti, nessun comando
    // in corso da un secondo): la foto mostra chi ha la tastiera, col suo bordo azzurro
    let tab = slint::Timer::default();
    if let Some(volte) = dopo("--tab").and_then(|n| n.parse::<usize>().ok()) {
        let debole = ui.as_weak();
        let giri = std::cell::Cell::new(0);
        tab.start(slint::TimerMode::Repeated, Duration::from_millis(200), move || {
            let Some(ui) = debole.upgrade() else { return };
            let st = ui.global::<Stato>();
            if giri.get() > 5 {
                return;
            }
            if st.get_caricando() || st.get_nomi().row_count() == 0 || viste::occupati() > 0 {
                giri.set(0);
                return;
            }
            giri.set(giri.get() + 1);
            if giri.get() == 5 {
                for _ in 0..volte {
                    let t: slint::SharedString = slint::platform::Key::Tab.into();
                    ui.window().dispatch_event(slint::platform::WindowEvent::KeyPressed { text: t.clone() });
                    ui.window().dispatch_event(slint::platform::WindowEvent::KeyReleased { text: t });
                }
                giri.set(100);   // una volta sola
            }
        });
    }

    // una volta al secondo: i file di stato (THE COMMAND 2.14), il tempo della verifica e da quanto si aspetta tcv,
    // la tastiera e la «Dimensione testo» di Windows (cambia anche a finestra aperta)
    let debole = ui.as_weak();
    let battito = slint::Timer::default();
    battito.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(ui) = debole.upgrade() {
            viste::guarda(&ui);
            viste::tempo(&ui);
            viste::tastiera(&ui);
            testo::aggiorna(&ui);
        }
    });

    // PROVE: `--foto file.png` disegna la finestra in un file ed esce, senza mostrarla.
    //   --vista <nome>      la sezione aperta (controlla, problemi, prompt, correzioni, impostazioni)
    //   --progetto <nome>   il progetto scelto
    //   --misura 1600x1000  la misura della finestra
    //   --attesa 1500       millisecondi minimi prima della foto (poi si aspetta che i comandi finiscano)
    //   --aggiungi <percorso>  il dialogo «Aggiungi una cartella» con quel percorso, AGGIUNGI gia' premuto
    //   --testo 150         la «Dimensione testo» di Windows da usare (100-225), senza cambiare Windows
    //   --tab 3             Tab premuto 3 volte prima della foto (si vede chi ha la tastiera)
    if let Some(file) = dopo("--foto") {
        let misura = dopo("--misura").and_then(|m| { let (w, h) = m.split_once('x')?; Some((w.parse().ok()?, h.parse().ok()?)) }).unwrap_or((1600, 1000));
        let attesa = dopo("--attesa").and_then(|a| a.parse().ok()).unwrap_or(1500);
        foto::scatta(&ui, &file, misura, Duration::from_millis(attesa));
        slint::run_event_loop()?;
        return Ok(());
    }
    ui.run()?;
    // i tcv ancora accesi si chiudono con la finestra (Job Object, tcv.rs): anche se qui non si arrivasse
    Ok(())
}
