// THE CODE VERIFIER — la finestra (Slint).
//
// Si apre con `tcv finestra`. Non ha logica sua: ogni dato e ogni azione sono un comando del registro di
// tcv (THE COMMAND), lanciato come dal terminale (`src/tcv.rs`); la tabella dei bottoni e' in
// `src/bottoni.rs`. Cosi' la finestra e il terminale fanno esattamente la stessa cosa.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;

use slint::Model;

use slint::ComponentHandle;

slint::include_modules!();

mod bottoni;
mod foto;
mod guarda;
mod lingua;
mod tcv;
mod viste;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let argomenti: Vec<String> = std::env::args().collect();
    let dopo = |nome: &str| argomenti.iter().position(|a| a == nome).and_then(|i| argomenti.get(i + 1)).cloned();
    tcv::imposta(tcv::trova(&argomenti));
    // il disegno su processore, come THE QUANT: pochi megabyte, e niente scheda video occupata a finestra ferma
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-skia-software");
    }
    let ui = Principale::new()?;
    lingua::applica();
    viste::collega(&ui);
    let stato = ui.global::<Stato>();
    stato.on_chiudi(|| { let _ = slint::quit_event_loop(); });
    if let Some(v) = dopo("--vista") {
        stato.set_vista(v.into());
    }

    // la versione (e se tcv si lancia davvero)
    let debole = ui.as_weak();
    std::thread::spawn(move || {
        let esito = tcv::stato(&std::env::temp_dir());
        let _ = debole.upgrade_in_event_loop(move |ui| {
            let st = ui.global::<Stato>();
            match esito {
                Ok(v) => st.set_versione(v.get("version").and_then(|x| x.as_str()).unwrap_or("").into()),
                Err(e) => st.set_guasto(e.into()),
            }
        });
    });
    viste::rileggi(&ui);
    // PROVE: `--progetto <nome>` sceglie un progetto appena i progetti sono letti; `--cerca` cerca subito
    // le sue correzioni (il bottone CERCA), `--verifica` lo verifica (il bottone VERIFICA)
    let scelta = slint::Timer::default();
    if let Some(nome) = dopo("--progetto") {
        let debole = ui.as_weak();
        let cerca = argomenti.iter().any(|a| a == "--cerca");
        let verifica = argomenti.iter().any(|a| a == "--verifica");
        let fatto = std::cell::Cell::new(false);
        scelta.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
            let Some(ui) = debole.upgrade() else { return };
            let st = ui.global::<Stato>();
            if fatto.get() || st.get_caricando() || st.get_nomi().row_count() == 0 {
                return;
            }
            fatto.set(true);
            let nomi = st.get_nomi();
            if let Some(i) = (0..nomi.row_count()).find(|i| nomi.row_data(*i).is_some_and(|n| n.eq_ignore_ascii_case(&nome))) {
                viste::scegli(&ui, i as i32);
                if cerca {
                    viste::cerca_correzioni(&ui);
                }
                if verifica {
                    ui.global::<StatoVerifica>().set_modo(1);
                    viste::verifica(&ui);
                }
            }
        });
    }

    // una volta al secondo: la firma dei file di stato (THE COMMAND 2.14) e il tempo della verifica
    let debole = ui.as_weak();
    let battito = slint::Timer::default();
    battito.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(ui) = debole.upgrade() {
            viste::guarda(&ui);
            viste::tempo(&ui);
        }
    });

    // PROVE: `--foto file.png` disegna la finestra in un file ed esce, senza mostrarla.
    //   --vista <nome>      la sezione aperta (cruscotto, verifica, risultati, correzioni, impostazioni)
    //   --progetto <nome>   il progetto scelto
    //   --misura 1600x1000  la misura della finestra
    //   --attesa 1500       millisecondi minimi prima della foto (poi si aspetta che i comandi finiscano)
    if let Some(file) = dopo("--foto") {
        let misura = dopo("--misura").and_then(|m| { let (w, h) = m.split_once('x')?; Some((w.parse().ok()?, h.parse().ok()?)) }).unwrap_or((1600, 1000));
        let attesa = dopo("--attesa").and_then(|a| a.parse().ok()).unwrap_or(1500);
        foto::scatta(&ui, &file, misura, Duration::from_millis(attesa));
        slint::run_event_loop()?;
        return Ok(());
    }
    ui.run()?;
    Ok(())
}
