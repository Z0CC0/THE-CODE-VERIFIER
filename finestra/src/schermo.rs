// LO SCHERMO E LA MISURA DELLA FINESTRA (punto 28 della lista della finestra).
//
// Dove e quanto grande si apre la finestra, e quanto si puo' stringere. Prima si apriva sempre a 1600x1000 dove
// capitava, e non si stringeva sotto 1180x680 punti: su uno schermo 1080p al 175-200% (960x540 punti) usciva dallo
// schermo con i tasti chiudi e riduci. Adesso:
//   - la prima volta si apre al centro dell'area di lavoro dello schermo principale (senza la barra delle
//     applicazioni), a 1600x1000 punti se ci stanno, se no al 94% dell'area;
//   - la misura minima e' 1180x680 punti, o l'area di lavoro se e' piu' piccola: la finestra ci sta sempre;
//   - misura, posizione e «ingrandita» si ricordano tra un avvio e l'altro (preferenze, chiave `window`, scritte da
//     `preferences.change` come ogni altra scelta della finestra), e all'avvio si riportano dentro uno schermo che
//     c'e' (uno schermo staccato, una risoluzione o una scala cambiate).
// I conti sono in pixel fisici, come le coordinate di Windows (gli schermi possono avere scale diverse); le misure
// in punti (logiche) si moltiplicano per la scala dello schermo.
use serde_json::{json, Value};

/// La misura comoda della finestra, in punti: quella della prima apertura, se ci sta.
pub const COMODA: (f32, f32) = (1600.0, 1000.0);
/// La misura minima in punti, se lo schermo la permette.
pub const MINIMA: (f32, f32) = (1180.0, 680.0);
/// La prima apertura non occupa piu' di questa parte dell'area di lavoro (resta un margine attorno).
const RIEMPIE: f32 = 0.94;
/// Una finestra ricordata che di uno schermo tocca meno di questi pixel per lato si considera fuori schermo.
const VISIBILE: i32 = 100;

/// Un rettangolo in pixel fisici dello schermo (lo schermo principale comincia a 0,0; gli altri anche in negativo).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rett {
    pub x: i32,
    pub y: i32,
    pub largo: i32,
    pub alto: i32,
}

impl Rett {
    pub fn new(x: i32, y: i32, largo: i32, alto: i32) -> Rett {
        Rett { x, y, largo, alto }
    }

    /// La parte in comune con un altro rettangolo (larghezza e altezza, 0 se non si toccano).
    fn comune(&self, altro: &Rett) -> (i32, i32) {
        let l = (self.x + self.largo).min(altro.x + altro.largo) - self.x.max(altro.x);
        let a = (self.y + self.alto).min(altro.y + altro.alto) - self.y.max(altro.y);
        (l.max(0), a.max(0))
    }
}

/// Uno schermo: l'area di lavoro (senza la barra delle applicazioni) e la scala (1.0 = 100%, 1.5 = 150%...).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Schermo {
    pub lavoro: Rett,
    pub scala: f32,
    pub principale: bool,
}

/// La finestra: il rettangolo «normale» (quello a cui torna quando non e' ingrandita) e se e' ingrandita.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posto {
    pub rett: Rett,
    pub ingrandita: bool,
}

impl Posto {
    /// Dalle preferenze (`preferences.read`, chiave window): {"x", "y", "width", "height", "maximized"}.
    pub fn da_json(v: &Value) -> Option<Posto> {
        let n = |chiave: &str| v.get(chiave).and_then(Value::as_i64).and_then(|x| i32::try_from(x).ok());
        let (x, y, largo, alto) = (n("x")?, n("y")?, n("width")?, n("height")?);
        if largo <= 0 || alto <= 0 {
            return None;
        }
        let ingrandita = v.get("maximized").and_then(Value::as_bool).unwrap_or(false);
        Some(Posto { rett: Rett::new(x, y, largo, alto), ingrandita })
    }

    /// Per `preferences.change window=...`.
    pub fn in_json(&self) -> Value {
        json!({"x": self.rett.x, "y": self.rett.y, "width": self.rett.largo, "height": self.rett.alto,
               "maximized": self.ingrandita})
    }
}

/// Come aprire la finestra: dove, quanto grande, se ingrandita, e la misura minima (in punti) per quello schermo.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Apertura {
    pub posto: Posto,
    pub minimo: (f32, f32),
    pub scala: f32,
}

/// La misura minima in punti su uno schermo: 1180x680, o l'area di lavoro se e' piu' piccola.
pub fn minimo(s: &Schermo) -> (f32, f32) {
    let scala = s.scala.max(0.5);
    (MINIMA.0.min((s.lavoro.largo as f32 / scala).floor()), MINIMA.1.min((s.lavoro.alto as f32 / scala).floor()))
}

fn in_pixel(punti: f32, scala: f32) -> i32 {
    (punti * scala).round() as i32
}

/// Lo schermo su cui sta di piu' un rettangolo (almeno VISIBILE pixel per lato); se nessuno, il principale.
fn schermo_di<'a>(r: &Rett, schermi: &'a [Schermo]) -> Option<&'a Schermo> {
    let migliore = schermi.iter()
        .map(|s| (s, r.comune(&s.lavoro)))
        .filter(|(_, (l, a))| *l >= VISIBILE.min(r.largo) && *a >= VISIBILE.min(r.alto))
        .max_by_key(|(_, (l, a))| i64::from(*l) * i64::from(*a))
        .map(|(s, _)| s);
    migliore.or_else(|| principale(schermi))
}

fn principale(schermi: &[Schermo]) -> Option<&Schermo> {
    schermi.iter().find(|s| s.principale).or(schermi.first())
}

/// Un rettangolo dentro l'area di lavoro di uno schermo: largo e alto almeno il minimo e al massimo l'area,
/// spostato quanto basta per starci tutto.
fn dentro(r: Rett, s: &Schermo) -> Rett {
    let (ml, ma) = minimo(s);
    let w = s.lavoro;
    let largo = r.largo.clamp(in_pixel(ml, s.scala).min(w.largo), w.largo);
    let alto = r.alto.clamp(in_pixel(ma, s.scala).min(w.alto), w.alto);
    let x = r.x.clamp(w.x, w.x + w.largo - largo);
    let y = r.y.clamp(w.y, w.y + w.alto - alto);
    Rett::new(x, y, largo, alto)
}

/// La prima apertura su uno schermo: 1600x1000 punti se ci stanno (con il margine), al centro dell'area di lavoro.
fn prima_volta(s: &Schermo) -> Rett {
    let w = s.lavoro;
    let largo = in_pixel(COMODA.0, s.scala).min((w.largo as f32 * RIEMPIE) as i32);
    let alto = in_pixel(COMODA.1, s.scala).min((w.alto as f32 * RIEMPIE) as i32);
    let r = Rett::new(w.x + (w.largo - largo) / 2, w.y + (w.alto - alto) / 2, largo, alto);
    // se il 94% e' sotto il minimo, dentro() la porta al minimo (che sta sempre nell'area)
    let d = dentro(r, s);
    Rett::new(w.x + (w.largo - d.largo) / 2, w.y + (w.alto - d.alto) / 2, d.largo, d.alto)
}

/// Dove e come aprire la finestra: dal posto ricordato (riportato dentro uno schermo che c'e'), o la prima volta.
/// Senza schermi (un sistema dove non si sa leggerli) niente: restano la misura e il posto che sceglie Slint.
pub fn apertura(ricordato: Option<Posto>, schermi: &[Schermo]) -> Option<Apertura> {
    let (posto, s) = match ricordato {
        Some(p) => {
            let s = schermo_di(&p.rett, schermi)?;
            (Posto { rett: dentro(p.rett, s), ingrandita: p.ingrandita }, s)
        }
        None => {
            let s = principale(schermi)?;
            (Posto { rett: prima_volta(s), ingrandita: false }, s)
        }
    };
    Some(Apertura { posto, minimo: minimo(s), scala: s.scala })
}

/// La misura minima per la finestra che sta in questo rettangolo (lo schermo su cui sta di piu'): quando la si
/// sposta su uno schermo piu' piccolo, il minimo scende e la finestra ci sta ancora.
pub fn minimo_per(r: &Rett, schermi: &[Schermo]) -> Option<(f32, f32)> {
    schermo_di(r, schermi).map(minimo)
}

/// La scala chiesta con SLINT_SCALE_FACTOR (le prove): vale per tutti gli schermi, come fa Slint.
pub fn scala_forzata() -> Option<f32> {
    std::env::var("SLINT_SCALE_FACTOR").ok()?.trim().parse::<f32>().ok().filter(|s| *s > 0.0)
}

/// Gli schermi del computer, con l'area di lavoro in pixel fisici e la scala di ciascuno.
#[cfg(windows)]
pub fn schermi() -> Vec<Schermo> {
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO};
    use windows_sys::Win32::UI::HiDpi::{
        GetDpiForMonitor, SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;

    unsafe extern "system" fn uno(m: HMONITOR, _: HDC, _: *mut RECT, dati: LPARAM) -> BOOL {
        // SAFETY: dati e' il Vec passato qui sotto a EnumDisplayMonitors, vivo per tutta la chiamata
        let elenco = unsafe { &mut *(dati as *mut Vec<Schermo>) };
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(m, &mut info) } != 0 {
            let (mut dx, mut dy) = (96u32, 96u32);
            let scala = if unsafe { GetDpiForMonitor(m, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) } == 0 { dx as f32 / 96.0 } else { 1.0 };
            let r = info.rcWork;
            elenco.push(Schermo {
                lavoro: Rett::new(r.left, r.top, r.right - r.left, r.bottom - r.top),
                scala,
                principale: info.dwFlags & MONITORINFOF_PRIMARY != 0,
            });
        }
        1
    }

    let mut elenco: Vec<Schermo> = Vec::new();
    // in pixel fisici anche se il filo non sapesse ancora delle scale (lo dice winit al processo, ma non si sa quando)
    let prima = unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    unsafe { EnumDisplayMonitors(std::ptr::null_mut(), std::ptr::null(), Some(uno), &mut elenco as *mut Vec<Schermo> as LPARAM) };
    if !prima.is_null() {
        unsafe { SetThreadDpiAwarenessContext(prima) };
    }
    if let Some(s) = scala_forzata() {
        elenco.iter_mut().for_each(|x| x.scala = s);
    }
    elenco
}

#[cfg(not(windows))]
pub fn schermi() -> Vec<Schermo> {
    Vec::new()
}

#[cfg(test)]
mod prove {
    use super::*;

    /// Uno schermo 1920x1080 con la barra delle applicazioni in basso (48 punti), alla scala data.
    fn hd(scala: f32) -> Schermo {
        let barra = (48.0 * scala).round() as i32;
        Schermo { lavoro: Rett::new(0, 0, 1920, 1080 - barra), scala, principale: true }
    }

    fn sta_dentro(r: &Rett, s: &Schermo) -> bool {
        let w = s.lavoro;
        r.x >= w.x && r.y >= w.y && r.x + r.largo <= w.x + w.largo && r.y + r.alto <= w.y + w.alto
    }

    #[test]
    fn la_prima_volta_sta_dentro_lo_schermo_a_ogni_scala() {
        for scala in [1.0, 1.25, 1.5, 1.75, 2.0, 2.25] {
            let s = hd(scala);
            let a = apertura(None, &[s]).unwrap();
            assert!(sta_dentro(&a.posto.rett, &s), "{scala}: {:?} fuori da {:?}", a.posto.rett, s.lavoro);
            assert!(!a.posto.ingrandita);
            // la misura minima in pixel ci sta, e la finestra non e' piu' piccola del minimo
            let (ml, ma) = a.minimo;
            assert!(in_pixel(ml, scala) <= s.lavoro.largo && in_pixel(ma, scala) <= s.lavoro.alto, "{scala}: minimo {:?}", a.minimo);
            assert!(a.posto.rett.largo >= in_pixel(ml, scala) && a.posto.rett.alto >= in_pixel(ma, scala), "{scala}");
        }
    }

    #[test]
    fn la_prima_volta_al_100_e_1600x1000_al_centro_se_ci_sta() {
        let s = Schermo { lavoro: Rett::new(0, 0, 3440, 1392), scala: 1.0, principale: true };
        let a = apertura(None, &[s]).unwrap();
        assert_eq!(a.posto.rett, Rett::new(920, 196, 1600, 1000));
        assert_eq!(a.minimo, MINIMA);
        // su un 1080p al 100% l'altezza scende al 94% dell'area di lavoro (1032 -> 970)
        let a = apertura(None, &[hd(1.0)]).unwrap();
        assert_eq!((a.posto.rett.largo, a.posto.rett.alto), (1600, 970));
        assert_eq!(a.posto.rett.x, 160);
    }

    #[test]
    fn al_200_per_cento_il_minimo_scende_e_i_tasti_restano_nello_schermo() {
        // 1920x1080 al 200%: 960x492 punti di area di lavoro, meno del minimo di sempre (1180x680)
        let s = hd(2.0);
        let a = apertura(None, &[s]).unwrap();
        assert_eq!(a.minimo, (960.0, 492.0));
        assert_eq!(a.posto.rett, Rett::new(0, 0, 1920, 984));
        // il bordo destro (dove stanno chiudi, ingrandisci, riduci) e' dentro lo schermo
        assert!(a.posto.rett.x + a.posto.rett.largo <= 1920);
        // al 150% l'area di lavoro e' 1280x672 punti: il minimo di sempre (680) gia' non ci stava in altezza
        assert_eq!(apertura(None, &[hd(1.5)]).unwrap().minimo, (1180.0, 672.0));
        // al 175%: 1097x569 punti
        assert_eq!(apertura(None, &[hd(1.75)]).unwrap().minimo, (1097.0, 569.0));
        // al 125% ci sta: 1536x816 punti
        assert_eq!(apertura(None, &[hd(1.25)]).unwrap().minimo, MINIMA);
    }

    #[test]
    fn il_posto_ricordato_si_riusa_se_lo_schermo_c_e() {
        let s = hd(1.0);
        let p = Posto { rett: Rett::new(100, 50, 1300, 800), ingrandita: true };
        let a = apertura(Some(p), &[s]).unwrap();
        assert_eq!(a.posto, p);
    }

    #[test]
    fn il_posto_ricordato_su_uno_schermo_staccato_torna_su_quello_principale() {
        // ricordato sul secondo schermo, a destra; adesso c'e' solo il principale
        let p = Posto { rett: Rett::new(2200, 100, 1600, 1000), ingrandita: false };
        let s = hd(1.0);
        let a = apertura(Some(p), &[s]).unwrap();
        assert!(sta_dentro(&a.posto.rett, &s), "{:?}", a.posto.rett);
        assert_eq!((a.posto.rett.largo, a.posto.rett.alto), (1600, 1000.min(s.lavoro.alto)));
        // e con i due schermi resta dov'era
        let secondo = Schermo { lavoro: Rett::new(1920, 0, 2560, 1400), scala: 1.0, principale: false };
        assert_eq!(apertura(Some(p), &[s, secondo]).unwrap().posto, p);
    }

    #[test]
    fn il_posto_ricordato_troppo_grande_o_mezzo_fuori_si_riporta_dentro() {
        let s = hd(1.0);
        // piu' grande dello schermo (era un 4K), e spostato in basso a destra
        let p = Posto { rett: Rett::new(1500, 900, 3000, 2000), ingrandita: false };
        let a = apertura(Some(p), &[s]).unwrap();
        assert_eq!(a.posto.rett, Rett::new(0, 0, 1920, 1032));
        // sopra lo schermo (y negativa): la barra del titolo torna raggiungibile
        let p = Posto { rett: Rett::new(200, -400, 1300, 800), ingrandita: false };
        let a = apertura(Some(p), &[s]).unwrap();
        assert_eq!(a.posto.rett.y, 0);
        assert!(sta_dentro(&a.posto.rett, &s));
        // piu' piccolo del minimo (preferenze scritte a mano): torna al minimo
        let p = Posto { rett: Rett::new(10, 10, 300, 200), ingrandita: false };
        let a = apertura(Some(p), &[s]).unwrap();
        assert_eq!((a.posto.rett.largo, a.posto.rett.alto), (1180, 680));
    }

    #[test]
    fn la_scala_cambiata_dal_100_al_200_rimpicciolisce_il_posto_ricordato() {
        // ricordato a 1600x1000 pixel con lo schermo al 100%; adesso lo stesso schermo e' al 200%
        let p = Posto { rett: Rett::new(160, 16, 1600, 1000), ingrandita: false };
        let s = hd(2.0);
        let a = apertura(Some(p), &[s]).unwrap();
        assert!(sta_dentro(&a.posto.rett, &s), "{:?}", a.posto.rett);
        assert_eq!(a.minimo, (960.0, 492.0));
    }

    #[test]
    fn il_minimo_segue_lo_schermo_su_cui_sta_la_finestra() {
        let grande = Schermo { lavoro: Rett::new(0, 0, 3840, 2100), scala: 1.5, principale: true };
        let piccolo = Schermo { lavoro: Rett::new(3840, 0, 1920, 1032), scala: 2.0, principale: false };
        assert_eq!(minimo_per(&Rett::new(100, 100, 1800, 1100), &[grande, piccolo]), Some(MINIMA));
        assert_eq!(minimo_per(&Rett::new(3900, 10, 1800, 1000), &[grande, piccolo]), Some((960.0, 516.0)));
    }

    #[test]
    fn senza_schermi_niente_apertura() {
        assert_eq!(apertura(None, &[]), None);
        let p = Posto { rett: Rett::new(0, 0, 1600, 1000), ingrandita: false };
        assert_eq!(apertura(Some(p), &[]), None);
    }

    #[test]
    fn il_posto_va_e_torna_dalle_preferenze() {
        let p = Posto { rett: Rett::new(-1500, 20, 1400, 900), ingrandita: true };
        assert_eq!(Posto::da_json(&p.in_json()), Some(p));
        // senza «maximized» non e' ingrandita; con misure senza senso o mancanti non c'e'
        assert_eq!(Posto::da_json(&json!({"x": 1, "y": 2, "width": 1300, "height": 700})).map(|p| p.ingrandita), Some(false));
        assert_eq!(Posto::da_json(&json!({"x": 1, "y": 2, "width": 0, "height": 700})), None);
        assert_eq!(Posto::da_json(&json!({"x": 1, "width": 1300, "height": 700})), None);
        assert_eq!(Posto::da_json(&Value::Null), None);
    }
}
