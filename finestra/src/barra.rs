// LA BARRA DEL TITOLO PER WINDOWS (punto 29 della lista della finestra).
//
// La finestra e' senza cornice (`no-frame`): la striscia nera in cima e i tre tasti li disegna Slint. Cosi' Windows
// non sapeva che la striscia e' una barra del titolo: il doppio clic non ingrandiva, e passando sul tasto □ non
// comparivano i layout di Windows 11 (Snap Layouts). Qui la finestra nativa (quella di winit, sotto Slint) riceve
// una risposta sua a WM_NCHITTEST, la domanda «cosa c'e' in questo punto?» che Windows fa a ogni movimento:
//   - la striscia del titolo (tranne i tre tasti e il bordo che ridimensiona) e' HTCAPTION: trascinare, il doppio
//     clic che ingrandisce o ripristina, lo Snap ai bordi dello schermo e il menu col tasto destro li fa Windows;
//   - il tasto □ e' HTMAXBUTTON: Windows 11 ci mostra i layout. Il clic su quel tasto allora arriva come messaggio
//     «fuori dalla finestra» (WM_NCLBUTTON*): qui lo si prende (Windows disegnerebbe un tasto suo, vecchio stile)
//     e si ingrandisce o ripristina come col clic di Slint; il mouse sopra e il tasto premuto si dicono a Slint
//     (allarga-sopra, allarga-premuto) perche' il tasto si illumini come gli altri due.
//   - riduci e chiudi restano della finestra: li gestisce Slint come prima.
// Le misure (striscia alta 32 punti, tasti larghi 46) sono quelle di `ui/principale.slint`; un collaudo
// (src/collaudi_ui.rs) controlla che il tasto □ disegnato stia dove dice `zona`.

/// L'altezza della striscia del titolo e la larghezza di un tasto, in punti (ui/principale.slint).
pub const ALTA: f32 = 32.0;
pub const TASTO: f32 = 46.0;
/// Il bordo che ridimensiona (resize-border-width di ui/principale.slint): li' decide Slint.
pub const BORDO: f32 = 5.0;

/// Cosa c'e' in un punto della finestra.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zona {
    /// della finestra: lo gestisce Slint (i tasti riduci e chiudi, il bordo, tutto il resto)
    Finestra,
    /// la barra del titolo
    Titolo,
    /// il tasto □
    Allarga,
}

/// Cosa c'e' nel punto x, y (pixel fisici dall'angolo in alto a sinistra della finestra), in una finestra larga
/// `largo` pixel, alla scala data.
pub fn zona(x: f32, y: f32, largo: f32, scala: f32, ingrandita: bool) -> Zona {
    let (alta, tasto, bordo) = (ALTA * scala, TASTO * scala, if ingrandita { 0.0 } else { BORDO * scala });
    if y < 0.0 || y >= alta || x < 0.0 || x >= largo {
        return Zona::Finestra;
    }
    // i tre tasti, da destra: chiudi, □, riduci
    let da_destra = largo - x;
    if da_destra <= 3.0 * tasto {
        return if da_destra > tasto && da_destra <= 2.0 * tasto && y >= bordo { Zona::Allarga } else { Zona::Finestra };
    }
    if y < bordo || x < bordo {
        return Zona::Finestra;
    }
    Zona::Titolo
}

#[cfg(windows)]
mod nativa {
    use std::cell::{Cell, RefCell};

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClientRect, IsZoomed, HTCAPTION, HTCLIENT, HTMAXBUTTON, WM_NCDESTROY, WM_NCHITTEST, WM_NCLBUTTONDBLCLK,
        WM_NCLBUTTONDOWN, WM_NCLBUTTONUP, WM_NCMOUSELEAVE, WM_NCMOUSEMOVE,
    };

    use slint::ComponentHandle;

    use super::{zona, Zona};
    use crate::Principale;

    thread_local! {
        // la finestra, per dirle del tasto □ (sul filo dell'interfaccia: la procedura della finestra gira li')
        static FINESTRA: RefCell<Option<slint::Weak<Principale>>> = const { RefCell::new(None) };
        static SOPRA: Cell<bool> = const { Cell::new(false) };
        static PREMUTO: Cell<bool> = const { Cell::new(false) };
    }

    /// Il numero della sottoclasse (SetWindowSubclass): uno qualsiasi, purche' sempre lo stesso.
    const ID: usize = 0x7463_7662;

    /// Dice a Slint del tasto □ (mouse sopra, premuto), quando cambia. Non subito: si e' dentro un messaggio di
    /// Windows e Slint potrebbe essere a meta' di qualcosa; ci pensa il ciclo degli eventi appena puo'.
    fn di_a_slint(sopra: bool, premuto: bool) {
        let (era_sopra, era_premuto) = (SOPRA.replace(sopra), PREMUTO.replace(premuto));
        if era_sopra == sopra && era_premuto == premuto {
            return;
        }
        FINESTRA.with(|f| {
            if let Some(debole) = f.borrow().clone() {
                let _ = debole.upgrade_in_event_loop(move |ui| {
                    ui.set_allarga_sopra(sopra);
                    ui.set_allarga_premuto(premuto);
                });
            }
        });
    }

    fn allarga_o_ripristina() {
        FINESTRA.with(|f| {
            if let Some(debole) = f.borrow().clone() {
                // come il clic di Slint sul tasto: root.maximized = !root.maximized
                let _ = debole.upgrade_in_event_loop(|ui| ui.window().set_maximized(!ui.window().is_maximized()));
            }
        });
    }

    fn scala(hwnd: HWND) -> f32 {
        if let Some(s) = crate::schermo::scala_forzata() {
            return s;
        }
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 }
    }

    fn zona_del_punto(hwnd: HWND, lparam: LPARAM) -> Zona {
        // il punto e' sullo schermo, in due parole di 16 bit con segno (gli schermi a sinistra hanno x negative)
        let mut p = POINT { x: (lparam & 0xffff) as u16 as i16 as i32, y: ((lparam >> 16) & 0xffff) as u16 as i16 as i32 };
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        unsafe {
            ScreenToClient(hwnd, &mut p);
            GetClientRect(hwnd, &mut r);
        }
        zona(p.x as f32, p.y as f32, (r.right - r.left) as f32, scala(hwnd), unsafe { IsZoomed(hwnd) } != 0)
    }

    unsafe extern "system" fn procedura(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, _id: usize, _dati: usize) -> LRESULT {
        match msg {
            WM_NCHITTEST => {
                let r = unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
                if r != HTCLIENT as LRESULT {
                    return r;
                }
                match zona_del_punto(hwnd, lparam) {
                    Zona::Titolo => HTCAPTION as LRESULT,
                    Zona::Allarga => HTMAXBUTTON as LRESULT,
                    Zona::Finestra => r,
                }
            }
            WM_NCMOUSEMOVE => {
                let sopra = wparam == HTMAXBUTTON as WPARAM;
                if sopra {
                    // per sapere quando il mouse esce (WM_NCMOUSELEAVE)
                    let mut t = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE | TME_NONCLIENT, hwndTrack: hwnd, dwHoverTime: 0 };
                    unsafe { TrackMouseEvent(&mut t) };
                }
                di_a_slint(sopra, sopra && PREMUTO.get());
                unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
            }
            WM_NCMOUSELEAVE => {
                di_a_slint(false, false);
                unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
            }
            // il tasto □: si prende qui (Windows disegnerebbe il suo), e il clic vale quando si lascia sopra il tasto
            WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK if wparam == HTMAXBUTTON as WPARAM => {
                di_a_slint(true, true);
                0
            }
            WM_NCLBUTTONUP if wparam == HTMAXBUTTON as WPARAM => {
                if PREMUTO.get() {
                    allarga_o_ripristina();
                }
                di_a_slint(true, false);
                0
            }
            WM_NCLBUTTONUP => {
                di_a_slint(false, false);
                unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
            }
            WM_NCDESTROY => {
                // la finestra si chiude: la procedura si stacca (come chiede SetWindowSubclass)
                unsafe { RemoveWindowSubclass(hwnd, Some(procedura), ID) };
                unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
            }
            _ => unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) },
        }
    }

    /// Mette la procedura sulla finestra nativa. false se la finestra non c'e' ancora (si riprova dopo).
    pub fn collega(ui: &Principale) -> bool {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let maniglia = ui.window().window_handle();
        let Ok(h) = maniglia.window_handle() else { return false };
        let RawWindowHandle::Win32(w) = h.as_raw() else { return true };   // non Windows: niente da fare
        let hwnd = w.hwnd.get() as HWND;
        FINESTRA.with(|f| *f.borrow_mut() = Some(ui.as_weak()));
        unsafe { SetWindowSubclass(hwnd, Some(procedura), ID, 0) };
        true
    }
}

/// Collega la barra del titolo a Windows appena la finestra nativa esiste (Slint la crea quando parte il ciclo
/// degli eventi): un Timer riprova ogni 50 ms e si ferma. Fuori da Windows non fa niente.
pub fn collega(ui: &crate::Principale) -> slint::Timer {
    let timer = slint::Timer::default();
    #[cfg(windows)]
    {
        use slint::ComponentHandle;
        let debole = ui.as_weak();
        let fatto = std::cell::Cell::new(false);
        timer.start(slint::TimerMode::Repeated, std::time::Duration::from_millis(50), move || {
            if fatto.get() {
                return;
            }
            if let Some(ui) = debole.upgrade() {
                fatto.set(nativa::collega(&ui));
            }
        });
    }
    #[cfg(not(windows))]
    let _ = ui;
    timer
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn la_striscia_e_il_titolo_tranne_i_tasti_e_il_bordo() {
        // 1400 punti al 100%: i tasti sono da 1262 a 1400 (riduci 1262-1308, □ 1308-1354, chiudi 1354-1400)
        assert_eq!(zona(600.0, 16.0, 1400.0, 1.0, false), Zona::Titolo);
        assert_eq!(zona(1330.0, 16.0, 1400.0, 1.0, false), Zona::Allarga);
        assert_eq!(zona(1280.0, 16.0, 1400.0, 1.0, false), Zona::Finestra, "riduci");
        assert_eq!(zona(1380.0, 16.0, 1400.0, 1.0, false), Zona::Finestra, "chiudi");
        // sotto la striscia, il bordo in alto e a sinistra (ridimensiona): della finestra
        assert_eq!(zona(600.0, 40.0, 1400.0, 1.0, false), Zona::Finestra);
        assert_eq!(zona(600.0, 2.0, 1400.0, 1.0, false), Zona::Finestra);
        assert_eq!(zona(2.0, 16.0, 1400.0, 1.0, false), Zona::Finestra);
        assert_eq!(zona(1330.0, 2.0, 1400.0, 1.0, false), Zona::Finestra);
        // ingrandita non c'e' il bordo: anche il primo pixel in alto e' titolo (si trascina giu' per ripristinare)
        assert_eq!(zona(600.0, 0.0, 1400.0, 1.0, true), Zona::Titolo);
        assert_eq!(zona(1330.0, 0.0, 1400.0, 1.0, true), Zona::Allarga);
    }

    #[test]
    fn le_zone_seguono_la_scala() {
        // al 150%: striscia alta 48 pixel, tasti larghi 69
        let largo = 2100.0;
        assert_eq!(zona(largo - 69.0 - 30.0, 40.0, largo, 1.5, false), Zona::Allarga);
        assert_eq!(zona(largo - 69.0 - 30.0, 50.0, largo, 1.5, false), Zona::Finestra);
        assert_eq!(zona(largo - 2.0 * 69.0 - 30.0, 40.0, largo, 1.5, false), Zona::Finestra, "riduci");
        assert_eq!(zona(largo - 3.0 * 69.0 - 30.0, 40.0, largo, 1.5, false), Zona::Titolo);
    }
}
