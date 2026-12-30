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

mod barra;
mod bottoni;
#[cfg(test)]
mod collaudi_chiavi;
#[cfg(test)]
mod collaudi_semplifica;
#[cfg(test)]
mod collaudi_tastiera;
#[cfg(test)]
mod collaudi_ui;
mod consigli;
mod documenti;
mod foto;
mod frecce;
mod guarda;
mod lingua;
mod prompt;
mod schermo;
mod tcv;
mod testo;
mod viste;

/// `1600x1000` -> (1600, 1000)
fn misura_di(m: &str) -> Option<(u32, u32)> {
    let (w, h) = m.split_once('x')?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

/// Il posto della finestra adesso: il rettangolo «normale» (solo quando non e' ingrandita ne' ridotta a icona) e
/// se e' ingrandita. Si segue una volta al secondo e alla chiusura, per ricordarlo (src/schermo.rs).
fn segui_posto(ui: &Principale, posto: &std::cell::Cell<Option<schermo::Posto>>) {
    let w = ui.window();
    if w.is_minimized() {
        return;
    }
    let ingrandita = w.is_maximized();
    let rett = match (ingrandita, posto.get()) {
        (true, Some(p)) => p.rett,
        (true, None) => return,
        (false, _) => {
            let (p, d) = (w.position(), w.size());
            if d.width == 0 || d.height == 0 {
                return;
            }
            schermo::Rett::new(p.x, p.y, d.width as i32, d.height as i32)
        }
    };
    posto.set(Some(schermo::Posto { rett, ingrandita }));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let argomenti: Vec<String> = std::env::args().collect();
    let dopo = |nome: &str| argomenti.iter().position(|a| a == nome).and_then(|i| argomenti.get(i + 1)).cloned();
    tcv::imposta(tcv::trova(&argomenti));
    // il disegno su processore, come THE QUANT: pochi megabyte, e niente scheda video occupata a finestra ferma
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-skia-software");
    }
    let foto = dopo("--foto");
    // LA LINGUA DI PARTENZA E IL POSTO DELLA FINESTRA: TCV_LANG o la lingua data da `tcv finestra`, e il posto
    // dell'ultima volta che `tcv finestra` ha gia' letto (TCV_FINESTRA_GEOMETRIA, vuota se non c'e'); cio' che manca
    // si legge dalle preferenze salvate (preferences.read), aspettate al massimo un secondo e mezzo per non mostrare
    // un attimo l'altra lingua o la finestra nel posto sbagliato
    let geometria_data = std::env::var("TCV_FINESTRA_GEOMETRIA").ok();
    let da_leggere = lingua::di_partenza().is_none() || (foto.is_none() && geometria_data.is_none());
    let preferenza = da_leggere.then(|| {
        let (manda, ricevi) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = manda.send(viste::preferenze_di_partenza()); });
        ricevi
    });
    let ui = Principale::new()?;
    let preferenze = preferenza.and_then(|ricevi| ricevi.recv_timeout(Duration::from_millis(1500)).ok().flatten());
    let iniziale = lingua::di_partenza().map(str::to_string).or_else(|| preferenze.as_ref().and_then(viste::lingua_di));
    lingua::imposta(iniziale.as_deref().unwrap_or("en"));
    let ricordato = match &geometria_data {
        Some(t) => serde_json::from_str::<serde_json::Value>(t).ok().as_ref().and_then(schermo::Posto::da_json),
        None => preferenze.as_ref().and_then(viste::posto_di),
    };
    // DOVE E QUANTO GRANDE: dentro l'area di lavoro dello schermo, con la misura minima che ci sta (src/schermo.rs)
    let posto: std::rc::Rc<std::cell::Cell<Option<schermo::Posto>>> = std::rc::Rc::default();
    if foto.is_none() {
        if let Some(a) = schermo::apertura(ricordato, &schermo::schermi()) {
            ui.set_minimo_largo(a.minimo.0);
            ui.set_minimo_alto(a.minimo.1);
            let r = a.posto.rett;
            ui.window().set_size(slint::PhysicalSize::new(r.largo as u32, r.alto as u32));
            ui.window().set_position(slint::PhysicalPosition::new(r.x, r.y));
            if a.posto.ingrandita {
                ui.window().set_maximized(true);
            }
            posto.set(Some(a.posto));
        }
    }
    // la «Dimensione testo» di Windows (o `--testo <percentuale>` per le prove), prima di disegnare
    testo::imposta(&ui, &argomenti);
    viste::collega(&ui);
    frecce::collega(&ui);
    let stato = ui.global::<Stato>();
    {
        // CHIUDI e Alt+F4: prima si guarda dov'e' la finestra (da mostrata), per ricordarlo
        let (debole, p) = (ui.as_weak(), posto.clone());
        stato.on_chiudi(move || {
            if let Some(ui) = debole.upgrade() {
                segui_posto(&ui, &p);
            }
            let _ = slint::quit_event_loop();
        });
        let (debole, p) = (ui.as_weak(), posto.clone());
        ui.window().on_close_requested(move || {
            if let Some(ui) = debole.upgrade() {
                segui_posto(&ui, &p);
            }
            slint::CloseRequestResponse::HideWindow
        });
    }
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
    // `--tutti` li controlla tutti; `--gruppo gravi|security|bugs|deps|complexity|simplify` apre i Problemi con quel gruppo;
    // `--prompt <richiesta>` apre il Prompt con quella richiesta e `--copia` lo copia negli appunti (il bottone
    // COPIA); `--chiedi explain|fix_one|review|simplify` e' CHIEDI A CLAUDE sul problema aperto nei Problemi;
    // `--premi non-mi-serve,messi-da-parte,rimetti` preme in fila quei bottoni di SI PUO' SEMPLIFICARE (scrive i
    // verdetti: usare un TCV_HOME di prova);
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
        let da_premere = std::cell::RefCell::new(dopo("--premi").map(|p| p.split(',').map(str::to_string).collect::<std::collections::VecDeque<_>>()).unwrap_or_default());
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
            if st.get_vista() == "problemi" && viste::occupati() == 0 {
                let r = ui.global::<StatoRisultati>();
                match da_premere.borrow_mut().pop_front().as_deref() {
                    Some("non-mi-serve") => r.invoke_non_mi_serve(),
                    Some("rimetti") => r.invoke_rimetti(),
                    Some("messi-da-parte") => {
                        r.set_da_parte(!r.get_da_parte());
                        r.invoke_filtri_cambiati();
                    }
                    _ => {}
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
    // la tastiera e la «Dimensione testo» di Windows (cambia anche a finestra aperta);
    // e (finestra vera) il posto da ricordare e la misura minima dello schermo su cui sta adesso
    let debole = ui.as_weak();
    let battito = slint::Timer::default();
    let (p, vera) = (posto.clone(), foto.is_none());
    battito.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(ui) = debole.upgrade() {
            viste::guarda(&ui);
            viste::tempo(&ui);
            viste::tastiera(&ui);
            if vera {
                segui_posto(&ui, &p);
                if let Some(minimo) = p.get().and_then(|x| schermo::minimo_per(&x.rett, &schermo::schermi())) {
                    if (ui.get_minimo_largo(), ui.get_minimo_alto()) != minimo {
                        ui.set_minimo_largo(minimo.0);
                        ui.set_minimo_alto(minimo.1);
                    }
                }
            }
            testo::aggiorna(&ui);
        }
    });

    // PROVE: `--foto file.png` disegna la finestra in un file ed esce, senza mostrarla.
    //   --vista <nome>      la sezione aperta (controlla, problemi, prompt, correzioni, impostazioni)
    //   --progetto <nome>   il progetto scelto
    //   --misura 1600x1000  la misura della finestra (in pixel; ed e' anche lo schermo: la misura minima ci sta)
    //   --schermo 1920x1032 uno schermo finto con quell'area di lavoro (in pixel, alla scala di SLINT_SCALE_FACTOR):
    //                       la finestra si apre come la prima volta su quello schermo (misura e minimo di src/schermo.rs)
    //   --attesa 1500       millisecondi minimi prima della foto (poi si aspetta che i comandi finiscano)
    //   --aggiungi <percorso>  il dialogo «Aggiungi una cartella» con quel percorso, AGGIUNGI gia' premuto
    //   --testo 150         la «Dimensione testo» di Windows da usare (100-225), senza cambiare Windows
    //   --tab 3             Tab premuto 3 volte prima della foto (si vede chi ha la tastiera)
    if let Some(file) = foto {
        let scala = schermo::scala_forzata().unwrap_or(1.0);
        let finto = dopo("--schermo").as_deref().and_then(misura_di);
        let (largo, alto) = finto.or_else(|| dopo("--misura").as_deref().and_then(misura_di)).unwrap_or((1600, 1000));
        let s = schermo::Schermo { lavoro: schermo::Rett::new(0, 0, largo as i32, alto as i32), scala, principale: true };
        let misura = match (finto, schermo::apertura(None, &[s])) {
            (Some(_), Some(a)) => (a.posto.rett.largo as u32, a.posto.rett.alto as u32),
            _ => (largo, alto),
        };
        let minimo = schermo::minimo(&s);
        ui.set_minimo_largo(minimo.0);
        ui.set_minimo_alto(minimo.1);
        let attesa = dopo("--attesa").and_then(|a| a.parse().ok()).unwrap_or(1500);
        foto::scatta(&ui, &file, misura, Duration::from_millis(attesa));
        slint::run_event_loop()?;
        return Ok(());
    }
    // la barra del titolo per Windows: doppio clic, Snap, i layout di Windows 11 sul tasto □ (src/barra.rs)
    let _barra = barra::collega(&ui);
    ui.show()?;
    slint::run_event_loop()?;
    segui_posto(&ui, &posto);
    ui.hide()?;
    // MISURA E POSIZIONE PER LA PROSSIMA VOLTA, se sono cambiate: a finestra gia' nascosta (preferences.change
    // impiega un attimo); i tcv ancora accesi si chiudono con la finestra (Job Object, tcv.rs)
    if let Some(p) = posto.get() {
        if Some(p) != ricordato {
            let _ = viste::ricorda_posto(&p);
        }
    }
    Ok(())
}
