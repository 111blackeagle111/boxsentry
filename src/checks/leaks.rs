//! Controllo dei data breach.
//!
//! * Email → XposedOrNot + API pubblica di LeakCheck (entrambe gratuite, senza chiave).
//! * Telefono → LeakCheck Pro (serve una chiave API personale: nessun servizio gratuito
//!   offre la ricerca dei numeri di telefono tramite API). Senza chiave vengono mostrati
//!   consigli e le verifiche gratuite da fare dal browser.
//! * Password → Pwned Passwords di Have I Been Pwned con k-anonymity: la password viene
//!   trasformata in SHA-1 sul computer e al server arrivano solo i primi 5 caratteri dell'hash.
//!   La password non lascia mai il computer e viene cancellata dalla memoria subito dopo.

use std::collections::BTreeMap;

use serde_json::Value;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

pub(crate) fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn valid_email(email: &str) -> bool {
    let e = email.trim();
    let Some((user, domain)) = e.split_once('@') else { return false };
    !user.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !e.contains(' ')
}

/// Un data breach trovato, con i tipi di dati esposti.
#[derive(Default)]
struct Breach {
    name: String,
    date: String,
    data: Vec<String>,
}

/// Unisce breach con lo stesso nome provenienti da fonti diverse.
fn merge(list: Vec<Breach>) -> Vec<Breach> {
    let mut map: BTreeMap<String, Breach> = BTreeMap::new();
    for b in list {
        let key = b.name.to_lowercase().replace([' ', '.', '-'], "").trim_end_matches("com").to_string();
        let e = map.entry(key).or_insert_with(|| Breach { name: b.name.clone(), ..Default::default() });
        if e.date.is_empty() {
            e.date = b.date;
        }
        for d in b.data {
            if !e.data.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                e.data.push(d);
            }
        }
    }
    map.into_values().collect()
}

fn breach_lines(breaches: &[Breach]) -> String {
    breaches
        .iter()
        .map(|b| {
            let date = if b.date.is_empty() { String::new() } else { format!(" ({})", b.date) };
            let data = if b.data.is_empty() { String::new() } else { format!(": {}", b.data.join(", ")) };
            format!("• {}{date}{data}", b.name)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn exposed(breaches: &[Breach], needle: &str) -> bool {
    breaches.iter().any(|b| b.data.iter().any(|d| d.to_lowercase().contains(needle)))
}

// ---------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------

enum Source {
    Found(Vec<Breach>),
    NotFound,
    Unavailable,
}

fn xposedornot(email: &str) -> Source {
    let url = format!("https://api.xposedornot.com/v1/breach-analytics?email={}", encode(email));
    let Ok(resp) = http().get(&url).send() else { return Source::Unavailable };
    match resp.status().as_u16() {
        404 => return Source::NotFound,
        s if s >= 400 => return Source::Unavailable,
        _ => {}
    }
    let Ok(v) = resp.json::<Value>() else { return Source::Unavailable };
    let details = v["ExposedBreaches"]["breaches_details"].as_array().cloned().unwrap_or_default();
    if details.is_empty() {
        return Source::NotFound;
    }
    Source::Found(
        details
            .iter()
            .map(|b| Breach {
                name: b["breach"].as_str().unwrap_or("?").to_string(),
                date: b["xposed_date"].as_str().map(String::from).or_else(|| b["xposed_date"].as_u64().map(|n| n.to_string())).unwrap_or_default(),
                data: b["xposed_data"].as_str().unwrap_or("").split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
            })
            .collect(),
    )
}

fn leakcheck_public(email: &str) -> Source {
    let url = format!("https://leakcheck.io/api/public?check={}", encode(email));
    let Ok(resp) = http().get(&url).send() else { return Source::Unavailable };
    let Ok(v) = resp.json::<Value>() else { return Source::Unavailable };
    if v["success"].as_bool() != Some(true) {
        // "Not found" è la risposta normale quando l'indirizzo non compare in nessun leak.
        let err = v["error"].as_str().unwrap_or("").to_lowercase();
        return if err.contains("not found") { Source::NotFound } else { Source::Unavailable };
    }
    if v["found"].as_u64().unwrap_or(0) == 0 {
        return Source::NotFound;
    }
    let fields: Vec<String> = v["fields"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let sources = v["sources"].as_array().cloned().unwrap_or_default();
    Source::Found(
        sources
            .iter()
            .map(|s| Breach {
                name: s["name"].as_str().unwrap_or("?").to_string(),
                date: s["date"].as_str().unwrap_or("").to_string(),
                // L'API pubblica indica i campi esposti in totale, non per singolo breach.
                data: if sources.len() == 1 { fields.clone() } else { vec![] },
            })
            .collect(),
    )
}

/// Nomi dei furti di dati in cui compare l'email (per la scansione automatica).
/// `None` se nessun servizio ha risposto.
pub fn breach_names(email: &str) -> Option<Vec<String>> {
    let email = email.trim().to_lowercase();
    let mut breaches = Vec::new();
    let mut answered = false;
    for src in [xposedornot(&email), leakcheck_public(&email)] {
        match src {
            Source::Found(b) => {
                answered = true;
                breaches.extend(b);
            }
            Source::NotFound => answered = true,
            Source::Unavailable => {}
        }
    }
    answered.then(|| merge(breaches).into_iter().map(|b| b.name).collect())
}

pub fn check_email(email: &str) -> Vec<Finding> {
    let email = email.trim().to_lowercase();
    if !valid_email(&email) {
        return vec![f(Severity::Info, tr!("leak.email.invalid"))];
    }
    let mut breaches = Vec::new();
    let mut answered = false;
    for src in [xposedornot(&email), leakcheck_public(&email)] {
        match src {
            Source::Found(b) => {
                answered = true;
                breaches.extend(b);
            }
            Source::NotFound => answered = true,
            Source::Unavailable => {}
        }
    }
    if !answered {
        return vec![f(Severity::Info, tr!("leak.service_down")).detail(tr!("leak.service_down.detail"))];
    }
    if breaches.is_empty() {
        return vec![
            f(Severity::Ok, tr!("leak.email.clean"))
                .detail(tr!("leak.email.clean.detail", email = email))
                .advice(tr!("leak.email.clean.a1")),
        ];
    }
    let breaches = merge(breaches);
    let with_passwords: Vec<&str> = breaches
        .iter()
        .filter(|b| b.data.iter().any(|d| d.to_lowercase().contains("password")))
        .map(|b| b.name.as_str())
        .collect();
    let severity = if with_passwords.is_empty() { Severity::Warning } else { Severity::Critical };
    let mut finding = f(severity, tr!("leak.email.found", email = email, n = breaches.len())).detail(breach_lines(&breaches));
    if !with_passwords.is_empty() {
        finding = finding
            .advice(tr!("leak.email.pw_change", list = with_passwords.join(", ")))
            .advice(tr!("leak.email.pw_reuse"));
    }
    finding = finding.advice(tr!("leak.2fa")).advice(tr!("leak.password_manager"));
    if exposed(&breaches, "phone") {
        finding = finding.advice(tr!("leak.phone_exposed"));
    }
    if exposed(&breaches, "credit") || exposed(&breaches, "bank") {
        finding = finding.advice(tr!("leak.payment_exposed"));
    }
    let mut out = vec![finding.advice(tr!("leak.phishing"))];
    out.extend(two_factor(&breaches));
    out
}

// ---------------------------------------------------------------------------
// Verifica in due passaggi per i servizi coinvolti (2fa.directory, open source)
// ---------------------------------------------------------------------------

/// Toglie "www." e il dominio di primo livello: "www.LinkedIn.com" → "linkedin".
fn base_name(s: &str) -> String {
    let s = s.trim().to_lowercase();
    let s = s.strip_prefix("www.").unwrap_or(&s);
    match s.rsplit_once('.') {
        Some((a, tld)) if (2..=6).contains(&tld.len()) && tld.chars().all(|c| c.is_ascii_alphabetic()) => a.to_string(),
        _ => s.to_string(),
    }
}

/// Per ogni servizio coinvolto, il link alla guida per attivare la verifica in due passaggi.
fn match_2fa(names: &[&str], directory: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(list) = directory.as_array() else { return out };
    for name in names {
        let key = base_name(name);
        if key.len() < 3 {
            continue;
        }
        let hit = list.iter().find(|e| {
            let n = e[0].as_str().unwrap_or("").to_lowercase();
            let d = &e[1];
            let mut domains: Vec<String> = d["domain"].as_str().map(|x| vec![x.to_string()]).unwrap_or_default();
            domains.extend(d["additional-domains"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)));
            n == key || domains.iter().any(|x| base_name(x) == key)
        });
        if let Some(e) = hit {
            let d = &e[1];
            if d["tfa"].as_array().is_some_and(|a| !a.is_empty()) {
                let link = d["documentation"].as_str().map(String::from).or_else(|| d["domain"].as_str().map(|x| format!("https://{x}"))).unwrap_or_default();
                let label = e[0].as_str().unwrap_or(name).to_string();
                if !out.iter().any(|(l, _): &(String, String)| *l == label) {
                    out.push((label, link));
                }
            }
        }
    }
    out
}

fn two_factor(breaches: &[Breach]) -> Option<Finding> {
    let directory: Value = http().get("https://api.2fa.directory/v3/all.json").send().ok()?.json().ok()?;
    let names: Vec<&str> = breaches.iter().map(|b| b.name.as_str()).collect();
    let hits = match_2fa(&names, &directory);
    if hits.is_empty() {
        return None;
    }
    let lines: Vec<String> = hits.iter().map(|(n, l)| format!("• {n}: {l}")).collect();
    Some(
        f(Severity::Info, tr!(crate::i18n::plural("leak.tfa.title", hits.len()), n = hits.len()))
            .detail(format!("{}\n{}", tr!("leak.tfa.detail"), lines.join("\n")))
            .advice(tr!("leak.tfa.a1")),
    )
}

// ---------------------------------------------------------------------------
// Numero di telefono
// ---------------------------------------------------------------------------

/// Prefisso internazionale predefinito in base alla lingua dell'interfaccia.
fn default_country_code() -> Option<&'static str> {
    match crate::i18n::current().as_str() {
        "it" => Some("39"),
        "fr" => Some("33"),
        "de" => Some("49"),
        "es" => Some("34"),
        _ => None,
    }
}

/// Normalizza un numero in formato internazionale con sole cifre (es. "393331234567").
/// Accetta "+39 333 123 4567", "0039 333...", "333 1234567" (aggiunge il prefisso della lingua).
pub fn normalize_phone(input: &str) -> Option<String> {
    let t = input.trim();
    let digits: String = t.chars().filter(char::is_ascii_digit).collect();
    let intl = if t.starts_with('+') {
        digits
    } else if let Some(rest) = digits.strip_prefix("00") {
        rest.to_string()
    } else {
        let cc = default_country_code()?;
        // In Francia e Spagna/Germania lo 0 iniziale del numero nazionale si toglie.
        let national = if cc == "39" { digits.as_str() } else { digits.trim_start_matches('0') };
        format!("{cc}{national}")
    };
    (8..=15).contains(&intl.len()).then_some(intl)
}

pub fn check_phone(input: &str, api_key: &str) -> Vec<Finding> {
    let mut out = check_phone_leaks(input, api_key);
    // Numeri italiani: il Registro pubblico delle opposizioni blocca le telefonate commerciali.
    if normalize_phone(input).is_some_and(|n| n.starts_with("39")) {
        out.push(f(Severity::Info, tr!("leak.phone.rpo.title")).detail(tr!("leak.phone.rpo.detail")).advice(tr!("leak.phone.rpo.a1")).advice(tr!("leak.phone.rpo.a2")));
    }
    out
}

fn check_phone_leaks(input: &str, api_key: &str) -> Vec<Finding> {
    let Some(number) = normalize_phone(input) else {
        return vec![f(Severity::Info, tr!("leak.phone.invalid"))];
    };
    let shown = format!("+{number}");
    if api_key.trim().is_empty() {
        return vec![
            f(Severity::Info, tr!("leak.phone.nokey.title"))
                .detail(tr!("leak.phone.nokey.detail"))
                .advice(tr!("leak.phone.nokey.a1"))
                .advice(tr!("leak.phone.nokey.a2")),
            phone_tips(Severity::Info, tr!("leak.phone.tips.title")),
        ];
    }

    let resp = http()
        .get(format!("https://leakcheck.io/api/v2/query/{number}?type=phone"))
        .header("X-API-Key", api_key.trim())
        .header("Accept", "application/json")
        .send();
    let Ok(resp) = resp else {
        return vec![f(Severity::Info, tr!("leak.service_down")).detail(tr!("leak.service_down.detail"))];
    };
    let status = resp.status().as_u16();
    let v: Value = resp.json().unwrap_or(Value::Null);
    let err = v["error"].as_str().unwrap_or("").to_lowercase();
    if status == 401 || status == 403 || err.contains("key") {
        return vec![f(Severity::Info, tr!("leak.phone.badkey")).detail(v["error"].as_str().unwrap_or("").to_string())];
    }
    if status == 429 || err.contains("limit") {
        return vec![f(Severity::Info, tr!("leak.ratelimit"))];
    }
    if err.contains("not found") || v["found"].as_u64() == Some(0) {
        return vec![
            f(Severity::Ok, tr!("leak.phone.clean"))
                .detail(tr!("leak.phone.clean.detail", phone = shown))
                .advice(tr!("leak.phone.a_sms2fa")),
        ];
    }
    if v["success"].as_bool() != Some(true) {
        return vec![f(Severity::Info, tr!("leak.service_down")).detail(tr!("leak.service_down.detail"))];
    }
    let results = v["result"].as_array().cloned().unwrap_or_default();
    let breaches = merge(
        results
            .iter()
            .map(|r| Breach {
                name: r["source"]["name"].as_str().unwrap_or("?").to_string(),
                date: r["source"]["breach_date"].as_str().unwrap_or("").to_string(),
                data: r["fields"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
            })
            .collect(),
    );
    let mut finding = phone_tips(Severity::Warning, tr!("leak.phone.found", phone = shown, n = breaches.len()))
        .detail(breach_lines(&breaches));
    if exposed(&breaches, "password") {
        finding.severity = Severity::Critical;
        finding.advice.insert(0, tr!("leak.email.pw_reuse"));
    }
    vec![finding]
}

/// Consigli per proteggere il numero di telefono.
fn phone_tips(sev: Severity, title: String) -> Finding {
    f(sev, title)
        .advice(tr!("leak.phone.a_simswap"))
        .advice(tr!("leak.phone.a_sms2fa"))
        .advice(tr!("leak.phone.a_smishing"))
        .advice(tr!("leak.phone.a_social"))
        .advice(tr!("leak.phone.a_spam"))
}

// ---------------------------------------------------------------------------
// Password (k-anonymity)
// ---------------------------------------------------------------------------

/// Controlla la password. Il `String` ricevuto viene azzerato in memoria al termine.
pub fn check_password(password: Zeroizing<String>) -> Vec<Finding> {
    if password.is_empty() {
        return vec![];
    }
    // Robustezza calcolata sul computer con zxcvbn: nessun dato esce.
    let strength = strength_finding(&password);
    let hash = Zeroizing::new(hex::encode_upper(Sha1::digest(password.as_bytes())));
    drop(password);
    let (prefix, suffix) = hash.split_at(5);

    let resp = http()
        .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .header("Add-Padding", "true")
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.text());
    let Ok(body) = resp else {
        return vec![strength, f(Severity::Info, tr!("leak.service_down")).detail(tr!("leak.service_down.detail"))];
    };
    let count = body
        .lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, c)| c.trim().parse::<u64>().ok())
        .unwrap_or(0);

    if count == 0 {
        return vec![strength, f(Severity::Ok, tr!("leak.pw.clean")).detail(tr!("leak.pw.clean.detail"))];
    }
    vec![
        strength,
        f(Severity::Critical, tr!("leak.pw.found"))
            .detail(tr!("leak.pw.found.detail", count = count))
            .advice(tr!("leak.pw.a1"))
            .advice(tr!("leak.pw.a2"))
            .advice(tr!("leak.2fa")),
    ]
}

/// Tempo per indovinare la password, in parole semplici.
fn time_label(secs: f64) -> String {
    const MIN: f64 = 60.0;
    const HOUR: f64 = 3600.0;
    const DAY: f64 = 86400.0;
    const YEAR: f64 = 31_557_600.0;
    let key = match secs {
        s if s < MIN => "leak.pwstr.t.instant",
        s if s < HOUR => "leak.pwstr.t.minutes",
        s if s < DAY => "leak.pwstr.t.hours",
        s if s < 31.0 * DAY => "leak.pwstr.t.days",
        s if s < YEAR => "leak.pwstr.t.months",
        s if s < 100.0 * YEAR => "leak.pwstr.t.years",
        _ => "leak.pwstr.t.centuries",
    };
    tr!(key)
}

/// Punteggio zxcvbn (0-4) e secondi per indovinarla con un attacco su un archivio rubato
/// protetto bene (10.000 tentativi al secondo).
pub(crate) fn strength(password: &str) -> (u8, f64) {
    let e = zxcvbn::zxcvbn(password, &[]);
    let secs = std::time::Duration::from(e.crack_times().offline_slow_hashing_1e4_per_second()).as_secs_f64();
    (u8::from(e.score()), secs)
}

fn strength_finding(password: &str) -> Finding {
    let (score, secs) = strength(password);
    let time = time_label(secs);
    let detail = tr!("leak.pwstr.detail", score = score, time = time);
    match score {
        0 | 1 => f(Severity::Critical, tr!("leak.pwstr.weak")).detail(detail).advice(tr!("leak.pwstr.a1")).advice(tr!("leak.pwstr.a2")),
        2 => f(Severity::Warning, tr!("leak.pwstr.medium")).detail(detail).advice(tr!("leak.pwstr.a1")).advice(tr!("leak.pwstr.a2")),
        _ => f(Severity::Ok, tr!("leak.pwstr.strong")).detail(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robustezza_e_2fa() {
        assert!(strength("password").0 <= 1);
        assert!(strength("cavallo-batteria-graffetta-Tramonto-91").0 >= 3);
        let dir = serde_json::json!([
            ["LinkedIn", {"domain": "linkedin.com", "documentation": "https://www.linkedin.com/help/linkedin/answer/544", "tfa": ["sms", "totp"]}],
            ["Dropbox", {"domain": "dropbox.com", "additional-domains": ["getdropbox.com"], "tfa": ["totp"]}],
            ["Senza2FA", {"domain": "senza.it"}]
        ]);
        let hits = match_2fa(&["linkedin.com", "LinkedIn", "getdropbox.com", "Senza2FA", "Sconosciuto"], &dir);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].1, "https://www.linkedin.com/help/linkedin/answer/544");
        assert_eq!(hits[1], ("Dropbox".to_string(), "https://dropbox.com".to_string()));
    }
    #[test]
    fn email_validation() {
        assert!(valid_email("mario.rossi@example.it"));
        assert!(!valid_email("mario.rossi"));
        assert!(!valid_email("a@b"));
    }
    #[test]
    fn sha1_prefix() {
        // SHA-1 di "password" = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let h = hex::encode_upper(Sha1::digest(b"password"));
        assert_eq!(&h[..5], "5BAA6");
    }
    #[test]
    fn url_encoding() {
        assert_eq!(encode("a+b@x.it"), "a%2Bb%40x.it");
    }
    #[test]
    fn phone_normalization() {
        crate::i18n::set("it");
        assert_eq!(normalize_phone("+39 333 123 4567").as_deref(), Some("393331234567"));
        assert_eq!(normalize_phone("0039 333-1234567").as_deref(), Some("393331234567"));
        assert_eq!(normalize_phone("333 1234567").as_deref(), Some("393331234567"));
        assert_eq!(normalize_phone("12"), None);
        crate::i18n::set("fr");
        assert_eq!(normalize_phone("06 12 34 56 78").as_deref(), Some("33612345678"));
        crate::i18n::set("en");
        assert_eq!(normalize_phone("555 1234567"), None);
        assert_eq!(normalize_phone("+1 555 123 4567").as_deref(), Some("15551234567"));
    }
    #[test]
    fn merging() {
        let a = Breach { name: "LinkedIn".into(), date: "2012".into(), data: vec!["Passwords".into()] };
        let b = Breach { name: "linkedin.com".into(), date: String::new(), data: vec!["Email addresses".into(), "passwords".into()] };
        let m = merge(vec![a, b]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].data.len(), 2);
    }
}
