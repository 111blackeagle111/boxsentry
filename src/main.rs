// Nasconde la finestra del terminale su Windows nelle build di release.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

// Carica le traduzioni da `locales/` (inglese come lingua di riserva).
rust_i18n::i18n!("locales", fallback = "en");

mod app;
mod checks;
mod config;
mod history;
mod i18n;
mod model;
mod report;
mod schedule;
mod style;
mod updater;
mod util;

use model::Finding;

fn main() -> eframe::Result {
    updater::cleanup_old();
    let config = config::Config::load();
    i18n::init();
    if let Some(lang) = &config.language {
        i18n::set(lang);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == schedule::ARG) {
        schedule::background_scan();
        return Ok(());
    }
    if args.iter().any(|a| ["--cli", "--report", "--json", "--help", "-h", "--version", "-V"].contains(&a.as_str())) {
        attach_console();
        std::process::exit(cli(&args));
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("BoxSentry")
            .with_app_id("boxsentry")
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([780.0, 560.0])
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/boxsentry.png")).unwrap_or_default()),
        ..Default::default()
    };
    eframe::run_native("BoxSentry", options, Box::new(move |cc| Ok(Box::new(app::BoxSentryApp::new(cc, config)))))
}

/// Su Windows il programma non ha una finestra del terminale: per la riga di comando ci si
/// collega a quella da cui è stato avviato.
fn attach_console() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AttachConsole(pid: u32) -> i32;
        }
        // ATTACH_PARENT_PROCESS = (DWORD)-1
        unsafe {
            AttachConsole(u32::MAX);
        }
    }
}

/// Modalità a riga di comando (utile anche sui server, via SSH):
/// * `boxsentry --cli` stampa il rapporto nel terminale;
/// * `boxsentry --json` stampa i risultati in JSON;
/// * `boxsentry --report file.html` salva il report HTML.
///
/// Codice di uscita: 0 = nessun problema, 1 = problemi da sistemare, 2 = problemi gravi.
fn cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("BoxSentry {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", tr!("cli.help", version = env!("CARGO_PKG_VERSION")));
        return 0;
    }
    let all: Vec<Finding> = checks::full_scan();
    // I problemi ignorati nell'app non contano nemmeno da terminale.
    let config = config::Config::load();
    let mut refs: Vec<&Finding> = all.iter().filter(|f| !config.is_ignored(f)).collect();
    refs.sort_by_key(|f| std::cmp::Reverse(f.severity));
    if let Some(pos) = args.iter().position(|a| a == "--report") {
        let path = args.get(pos + 1).filter(|p| !p.starts_with("--")).cloned().unwrap_or_else(report::file_name);
        match std::fs::write(&path, report::html(&refs)) {
            Ok(()) => println!("{}", tr!("ui.report.saved", path = path)),
            Err(e) => eprintln!("{}", tr!("ui.report.error", error = e)),
        }
    } else if args.iter().any(|a| a == "--json") {
        let list: Vec<serde_json::Value> = refs
            .iter()
            .map(|f| {
                serde_json::json!({
                    "category": f.category.key(),
                    "severity": f.severity.css(),
                    "title": f.title,
                    "detail": f.detail,
                    "advice": f.advice,
                })
            })
            .collect();
        let out = serde_json::json!({ "version": env!("CARGO_PKG_VERSION"), "score": model::score(&refs), "findings": list });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        print!("{}", report::text(&refs));
    }
    if refs.iter().any(|f| f.severity == model::Severity::Critical) {
        2
    } else if refs.iter().any(|f| f.severity == model::Severity::Warning) {
        1
    } else {
        0
    }
}
