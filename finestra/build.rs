// Prima di costruire: l'interfaccia (Slint) e, su Windows, nome e icona dell'eseguibile
// (Gestione attivita' e la barra mostrano «THE CODE VERIFIER», non il nome del file).
fn main() {
    slint_build::compile("ui/principale.slint").unwrap();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/icona.ico")
            .set("FileDescription", "THE CODE VERIFIER")
            .set("ProductName", "THE CODE VERIFIER")
            .set("InternalName", "tcv-finestra");
        r.compile().unwrap();
    }
}
