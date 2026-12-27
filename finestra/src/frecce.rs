// LE FRECCE COME TAB: i pezzi dell'interfaccia chiamano `Frecce.passa` quando una freccia non serve a loro, e qui
// diventa un vero Tab (o Maiusc+Tab). Cosi' l'ordine, i pezzi spenti saltati e il giro chiuso dentro una domanda
// aperta sono quelli di Tab, senza una seconda strada da tenere uguale.
use std::time::Duration;

use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, SharedString};

use crate::{Frecce, Principale};

pub fn collega(ui: &Principale) {
    let debole = ui.as_weak();
    ui.global::<Frecce>().on_passa(move |avanti| {
        // al giro dopo: Slint sta ancora consegnando la freccia, e un tasto dentro l'altro non si manda
        let debole = debole.clone();
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = debole.upgrade() else { return };
            let tasto: SharedString = if avanti { Key::Tab } else { Key::Backtab }.into();
            ui.window().dispatch_event(WindowEvent::KeyPressed { text: tasto.clone() });
            ui.window().dispatch_event(WindowEvent::KeyReleased { text: tasto });
        });
    });
}
