// LA GRANDEZZA DEL TESTO: la «Dimensione testo» di Windows (Impostazioni > Accessibilita' > Dimensione testo, da
// 100% a 225%). Windows la scrive nel registro dell'utente, `HKCU\Software\Microsoft\Accessibility`, valore
// `TextScaleFactor` (un numero da 100 a 225; se manca vale 100). La finestra la legge all'avvio e una volta al
// secondo (cambia anche a finestra aperta) e la passa a `Tema.scala`: ogni carattere della finestra e' moltiplicato
// per lei. Qui si legge soltanto: l'impostazione di Windows non si tocca mai.
//
// PROVE: `--testo <percentuale>` (es. `--testo 150`) la impone per questa finestra e smette di leggere il registro,
// cosi' una foto mostra la finestra con il testo grande senza cambiare Windows.
use std::cell::Cell;

use slint::ComponentHandle;

use crate::{Principale, Tema};

thread_local! {
    // la percentuale imposta con `--testo`: se c'e', il registro non si legge
    static IMPOSTA: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Da percentuale di Windows a fattore: 100 -> 1.0, 225 -> 2.25. Fuori dai limiti di Windows si ferma ai limiti.
pub fn fattore(percentuale: u32) -> f32 {
    percentuale.clamp(100, 225) as f32 / 100.0
}

/// La percentuale scritta da Windows; None se il valore non c'e' (testo al 100%) o non si legge.
#[cfg(windows)]
fn dal_registro() -> Option<u32> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let chiave: Vec<u16> = "Software\\Microsoft\\Accessibility\0".encode_utf16().collect();
    let valore: Vec<u16> = "TextScaleFactor\0".encode_utf16().collect();
    let mut dato: u32 = 0;
    let mut misura: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: le stringhe finiscono con lo zero, il buffer e' un u32 e la sua misura e' detta giusta
    let esito = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            chiave.as_ptr(),
            valore.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut dato as *mut u32).cast(),
            &mut misura,
        )
    };
    (esito == 0).then_some(dato)
}

#[cfg(not(windows))]
fn dal_registro() -> Option<u32> {
    None
}

/// All'avvio: la percentuale di `--testo`, se c'e', altrimenti quella di Windows.
pub fn imposta(ui: &Principale, argomenti: &[String]) {
    let data = argomenti
        .iter()
        .position(|a| a == "--testo")
        .and_then(|i| argomenti.get(i + 1))
        .and_then(|p| p.trim_end_matches('%').parse::<u32>().ok());
    IMPOSTA.with(|c| c.set(data));
    aggiorna(ui);
}

/// Una volta al secondo (e all'avvio): se la «Dimensione testo» e' cambiata, la finestra si ridisegna con lei.
pub fn aggiorna(ui: &Principale) {
    let percentuale = IMPOSTA.with(Cell::get).or_else(dal_registro).unwrap_or(100);
    let nuovo = fattore(percentuale);
    let tema = ui.global::<Tema>();
    if (tema.get_scala() - nuovo).abs() > 0.001 {
        tema.set_scala(nuovo);
    }
}

#[cfg(test)]
mod collaudi {
    use super::fattore;

    #[test]
    fn la_percentuale_di_windows_diventa_un_fattore_nei_suoi_limiti() {
        assert_eq!(fattore(100), 1.0);
        assert_eq!(fattore(150), 1.5);
        assert_eq!(fattore(225), 2.25);
        // fuori dai limiti di Windows (un registro scritto a mano) si ferma ai limiti
        assert_eq!(fattore(0), 1.0);
        assert_eq!(fattore(400), 2.25);
    }
}
