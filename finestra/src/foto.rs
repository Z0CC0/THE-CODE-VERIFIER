// LE FOTO DELLA FINESTRA, per le prove e per la documentazione: `--foto file.png` disegna la finestra in
// un file PNG ed esce, senza mostrarla. Si scatta dopo l'attesa chiesta, quando i comandi lanciati dalla
// finestra sono tornati e la verifica e' finita (al massimo 60 secondi; con una verifica, 15 minuti). E' l'unico file che la finestra scrive: un'immagine
// chiesta da chi la lancia, non lo stato di TCV.
use std::time::{Duration, Instant};

use slint::ComponentHandle;

use crate::{viste, Principale, Stato, StatoControlla, StatoCorrezioni, StatoImpostazioni, StatoPrompt, StatoRisultati, StatoVerifica};

fn salva(finestra: &slint::Window, file: &str) -> Result<(), Box<dyn std::error::Error>> {
    let immagine = finestra.take_snapshot()?;
    let mut scrittore = png::Encoder::new(std::io::BufWriter::new(std::fs::File::create(file)?), immagine.width(), immagine.height());
    scrittore.set_color(png::ColorType::Rgba);
    scrittore.set_depth(png::BitDepth::Eight);
    scrittore.write_header()?.write_image_data(immagine.as_bytes())?;
    Ok(())
}

fn ferma(ui: &Principale) -> bool {
    ui.global::<Stato>().get_caricando()
        || ui.global::<StatoControlla>().get_caricando()
        || ui.global::<StatoRisultati>().get_caricando()
        || ui.global::<StatoCorrezioni>().get_caricando()
        || ui.global::<StatoImpostazioni>().get_caricando()
        || ui.global::<StatoVerifica>().get_in_corso()
        || ui.global::<StatoPrompt>().get_caricando()
        || ui.global::<StatoPrompt>().get_costruendo()
}

pub fn scatta(ui: &Principale, file: &str, misura: (u32, u32), attesa: Duration) {
    // La finestra NON si mostra: il disegno si fa lo stesso, e a schermo non compare niente.
    ui.window().set_size(slint::PhysicalSize::new(misura.0, misura.1));
    let debole = ui.as_weak();
    let file = file.to_string();
    let partenza = Instant::now();
    let timer = slint::Timer::default();
    let mut quiete = 0u32;
    let mut disegnata = String::new();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(200), move || {
        let Some(ui) = debole.upgrade() else { return };
        // la finestra nascosta non si disegna, e le sezioni (`if` di Slint) nascono solo al disegno: a ogni
        // sezione nuova un disegno a vuoto la fa nascere, cosi' i suoi Timer girano prima della foto
        let vista = ui.global::<Stato>().get_vista().to_string();
        if vista != disegnata {
            disegnata = vista;
            let _ = ui.window().take_snapshot();
        }
        if partenza.elapsed() < attesa {
            return;
        }
        // tre giri di fila senza comandi in corso: le risposte sono arrivate e disegnate
        quiete = if viste::occupati() == 0 && !ferma(&ui) { quiete + 1 } else { 0 };
        let massimo = Duration::from_secs(if ui.global::<StatoVerifica>().get_totali() > 0 { 900 } else { 60 });
        if quiete < 3 && partenza.elapsed() < attesa + massimo {
            return;
        }
        if let Err(e) = salva(ui.window(), &file) {
            eprintln!("foto: {e}");
        }
        let _ = slint::quit_event_loop();
    });
    std::mem::forget(timer);
}
