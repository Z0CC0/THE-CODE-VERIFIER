// Prima di costruire: l'interfaccia (Slint) e, su Windows, nome e icona dell'eseguibile
// (Gestione attivita' e la barra mostrano «THE CODE VERIFIER», non il nome del file).
fn main() {
    // i testi @tr(...) in inglese stanno in lang/en/LC_MESSAGES/tcv-finestra.po, dentro l'eseguibile;
    // senza contesto, cosi' la chiave e' solo il testo italiano (vedi src/lingua.rs)
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("lang")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/principale.slint", config).unwrap();
    // la stessa interfaccia per i collaudi dei clic e dei tasti (src/collaudi_ui.rs, motore di prova di Slint), con
    // le informazioni che servono a cercare gli elementi; la usa solo `cargo test`, l'eseguibile non la porta
    let radice = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let fuori = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("principale_prova.rs");
    let prova = slint_build::CompilerConfiguration::new()
        .with_bundled_translations(radice.join("lang"))
        .with_default_translation_context(slint_build::DefaultTranslationContext::None)
        .with_debug_info(true);
    slint_build::compile_with_output_path(radice.join("ui/principale.slint"), fuori, prova).unwrap();
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=lang");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/icona.ico")
            .set("FileDescription", "THE CODE VERIFIER")
            .set("ProductName", "THE CODE VERIFIER")
            .set("InternalName", "tcv-finestra");
        r.compile().unwrap();
    }
}
