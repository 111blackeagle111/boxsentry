//! Impostazioni salvate sul computer (lingua scelta e chiave LeakCheck facoltativa).
//! Percorso: cartella di configurazione dell'utente / boxsentry / config.json,
//! oppure accanto all'eseguibile nella versione portabile.

use std::path::PathBuf;

use serde_json::{Value, json};

/// Versione dell'avviso iniziale: se cambia il testo, lo si mostra di nuovo.
pub const DISCLAIMER_VERSION: u64 = 6;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    fn as_str(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "light" => Theme::Light,
            "dark" => Theme::Dark,
            _ => Theme::System,
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// Lingua scelta a mano; `None` = lingua del sistema.
    pub language: Option<String>,
    /// Chiave API LeakCheck Pro per la ricerca dei numeri di telefono.
    pub leakcheck_key: String,
    /// Versione dell'avviso sul funzionamento della scansione già letta e accettata.
    pub disclaimer_accepted: u64,
    pub theme: Theme,
    /// Controlla la presenza di una nuova versione all'avvio.
    pub check_updates: bool,
    /// Scansione automatica: "off", "daily" o "weekly".
    pub auto_scan: String,
    /// Problemi che l'utente ha deciso di ignorare (chiavi di `Finding::ignore_key`).
    pub ignored: Vec<String>,
    /// Email da ricontrollare nei leak a ogni scansione automatica.
    pub watch_emails: Vec<String>,
    /// Avvisa quando compare un dispositivo nuovo sulla rete (scansione automatica).
    pub watch_devices: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { language: None, leakcheck_key: String::new(), disclaimer_accepted: 0, theme: Theme::System, check_updates: true, auto_scan: "off".into(), ignored: vec![], watch_emails: vec![], watch_devices: false }
    }
}

/// Versione portabile: se accanto all'eseguibile c'è il file `portable`,
/// le impostazioni vengono salvate lì e non nella cartella dell'utente.
pub fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    dir.join("portable").is_file().then(|| dir.to_path_buf())
}

/// Cartella dei dati di BoxSentry (accanto al programma nella versione portabile).
pub fn data_dir() -> Option<PathBuf> {
    path().and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

fn path() -> Option<PathBuf> {
    if let Some(dir) = portable_dir() {
        return Some(dir.join("boxsentry-config.json"));
    }
    dirs::config_dir().map(|d| d.join("boxsentry").join("config.json"))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
}

impl Config {
    /// Il problema è stato ignorato dall'utente?
    pub fn is_ignored(&self, f: &crate::model::Finding) -> bool {
        !self.ignored.is_empty() && self.ignored.contains(&f.ignore_key())
    }

    pub fn load() -> Self {
        let Some(v) = path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok()) else {
            return Self::default();
        };
        Self {
            language: v["language"].as_str().map(String::from),
            leakcheck_key: v["leakcheck_key"].as_str().unwrap_or("").to_string(),
            disclaimer_accepted: v["disclaimer_accepted"].as_u64().unwrap_or(0),
            theme: Theme::parse(v["theme"].as_str().unwrap_or("system")),
            check_updates: v["check_updates"].as_bool().unwrap_or(true),
            auto_scan: v["auto_scan"].as_str().unwrap_or("off").to_string(),
            ignored: strings(&v["ignored"]),
            watch_emails: strings(&v["watch_emails"]),
            watch_devices: v["watch_devices"].as_bool().unwrap_or(false),
        }
    }

    pub fn save(&self) {
        let Some(p) = path() else { return };
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let v = json!({
            "language": self.language,
            "leakcheck_key": self.leakcheck_key,
            "disclaimer_accepted": self.disclaimer_accepted,
            "theme": self.theme.as_str(),
            "check_updates": self.check_updates,
            "auto_scan": self.auto_scan,
            "ignored": self.ignored,
            "watch_emails": self.watch_emails,
            "watch_devices": self.watch_devices,
        });
        if std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap_or_default()).is_ok() {
            restrict_permissions(&p);
        }
    }
}

/// Il file contiene la chiave API: su Linux e macOS lo rendiamo leggibile solo dall'utente.
fn restrict_permissions(_p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_p, std::fs::Permissions::from_mode(0o600));
    }
}
