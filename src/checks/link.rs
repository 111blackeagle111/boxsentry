//! Controllo di un link sospetto (ricevuto per email, SMS o WhatsApp), senza aprirlo.
//!
//! * Analisi locale dell'indirizzo: nomi di banche e servizi usati da siti che non sono quelli
//!   ufficiali, nomi quasi uguali (paypa1, amazom), caratteri ingannevoli (punycode), indirizzi
//!   IP al posto del nome, "utente@" davanti al dominio, collegamenti non cifrati.
//! * Liste pubbliche di siti di phishing (OpenPhish, Phishing Army).
//! * Età del dominio (RDAP): i siti di phishing hanno spesso pochi giorni.
//! * Link accorciati (bit.ly…): si chiede al servizio dove portano, senza visitare la
//!   destinazione.
//!
//! Al sito del link non viene mai inviato nulla.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

/// Marchi imitati spesso nel phishing in Italia: (nome, domini ufficiali).
const BRANDS: &[(&str, &[&str])] = &[
    ("poste", &["poste.it", "posteitaliane.it", "postepay.it"]),
    ("bancoposta", &["poste.it", "bancoposta.it"]),
    ("postepay", &["poste.it", "postepay.it"]),
    ("paypal", &["paypal.com", "paypal.it", "paypal.me"]),
    ("amazon", &["amazon.it", "amazon.com", "amzn.to", "amzn.eu", "a.co", "amazon.de", "amazon.fr", "amazon.es", "amazon.co.uk", "amazonaws.com"]),
    ("intesasanpaolo", &["intesasanpaolo.com", "intesasanpaolo.it"]),
    ("unicredit", &["unicredit.it", "unicredit.eu", "unicreditgroup.eu"]),
    ("fineco", &["finecobank.com", "fineco.it"]),
    ("mediolanum", &["bancamediolanum.it"]),
    ("satispay", &["satispay.com"]),
    ("revolut", &["revolut.com"]),
    ("nexi", &["nexi.it", "nexigroup.com"]),
    ("telepass", &["telepass.com"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("icloud", &["icloud.com", "apple.com"]),
    ("microsoft", &["microsoft.com", "live.com", "office.com", "microsoftonline.com"]),
    ("outlook", &["outlook.com", "live.com", "microsoft.com", "office.com"]),
    ("google", &["google.com", "google.it", "google.de", "google.fr", "google.es", "google.co.uk", "goo.gl", "g.co", "share.google", "youtube.com", "youtu.be"]),
    ("gmail", &["google.com", "gmail.com"]),
    ("netflix", &["netflix.com"]),
    ("facebook", &["facebook.com", "fb.com", "fb.me", "fb.watch"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net", "wa.me"]),
    ("inps", &["inps.it"]),
    ("agenziaentrate", &["agenziaentrate.gov.it", "agenziaentrateriscossione.gov.it"]),
    ("vodafone", &["vodafone.it", "vodafone.com"]),
    ("enel", &["enel.it", "enel.com"]),
    ("aruba", &["aruba.it"]),
    ("spid", &["spid.gov.it", "agid.gov.it", "poste.it", "aruba.it", "infocert.it", "namirialtsp.com", "sielte.it", "tim.it", "register.it", "lepida.it", "intesigroup.com", "etna.it", "teamsystem.com", "infocamere.it"]),
    ("dhl", &["dhl.com", "dhl.it", "dhl.de"]),
    ("brt", &["brt.it"]),
    ("gls", &["gls-italy.com", "gls-group.com", "gls-group.eu"]),
    ("tim", &["tim.it", "telecomitalia.it"]),
    ("ing", &["ing.it", "ing.com"]),
    ("hype", &["hype.it"]),
];

/// Servizi che accorciano i link: non si vede dove portano. In fondo gli accorciatori ufficiali
/// delle aziende, che si espandono per vedere la destinazione vera.
const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "t.co", "goo.su", "tiny.cc", "s.id", "v.gd", "buff.ly", "rebrand.ly", "bl.ink", "shorte.st", "clck.ru",
    "share.google", "g.co", "goo.gl", "youtu.be", "amzn.to", "amzn.eu", "a.co", "fb.me", "lnkd.in", "spoti.fi", "bit.do", "qrco.de",
];

/// Parte registrabile del dominio ("login.poste.it.verifica.xyz" → "verifica.xyz").
pub(crate) fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let n = labels.len();
    // Domini di secondo livello dei paesi (co.uk, com.br, gov.it…).
    let second = labels[n - 2];
    let take = if labels[n - 1].len() == 2 && ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne"].contains(&second) { 3 } else { 2 };
    labels[n.saturating_sub(take)..].join(".")
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Problemi trovati guardando solo l'indirizzo.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct LocalAnalysis {
    pub host: String,
    pub domain: String,
    /// Marchio imitato e motivo ("name" = il nome compare, "typo" = nome quasi uguale).
    pub brand: Option<(String, &'static str)>,
    pub punycode: bool,
    pub ip_host: bool,
    pub userinfo: bool,
    pub http: bool,
    pub shortener: bool,
    pub many_subdomains: bool,
    /// Sito ufficiale di uno dei marchi conosciuti.
    pub official: bool,
}

/// Aggiunge https:// se manca e toglie gli spazi.
pub(crate) fn normalize(input: &str) -> Option<reqwest::Url> {
    let s = input.trim().trim_matches(['<', '>', '"', '\'']);
    if s.is_empty() || s.contains(char::is_whitespace) {
        return None;
    }
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let url = reqwest::Url::parse(&with_scheme).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(())?;
    url.host_str()?;
    Some(url)
}

pub fn valid(input: &str) -> bool {
    normalize(input).is_some_and(|u| u.host_str().is_some_and(|h| h.contains('.') || h.contains(':')))
}

pub(crate) fn analyze(url: &reqwest::Url) -> LocalAnalysis {
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']).to_lowercase();
    let domain = registrable(&host);
    let mut a = LocalAnalysis {
        punycode: host.split('.').any(|l| l.starts_with("xn--")),
        ip_host: host.parse::<std::net::IpAddr>().is_ok(),
        userinfo: !url.username().is_empty() || url.password().is_some(),
        http: url.scheme() == "http",
        shortener: SHORTENERS.contains(&domain.as_str()),
        many_subdomains: host.split('.').count() > 5,
        host: host.clone(),
        domain: domain.clone(),
        brand: None,
        official: false,
    };
    if a.ip_host {
        return a;
    }
    let official = |list: &[&str]| list.iter().any(|d| domain == *d || host.ends_with(&format!(".{d}")) || host == *d);
    // Il nome del marchio in una parte del nome (sottodominio, dominio, separato da trattini)
    // oppure nel percorso; per i nomi brevi solo come parola intera.
    let words: Vec<&str> = host.split(['.', '-']).collect();
    let path = url.path().to_lowercase();
    if BRANDS.iter().any(|(_, domains)| official(domains)) {
        a.official = true; // è proprio il sito ufficiale
        return a;
    }
    for (brand, _) in BRANDS {
        let short = brand.len() <= 4;
        let in_host = if short { words.contains(brand) } else { host.contains(brand) };
        let in_path = !short && path.contains(brand) && !path.starts_with("/search");
        if in_host || in_path {
            a.brand = Some((brand.to_string(), "name"));
            return a;
        }
    }
    // Nomi quasi uguali (paypa1, amazom, unicrdit) solo per i nomi lunghi.
    let label = domain.split('.').next().unwrap_or("");
    for (brand, _) in BRANDS.iter().filter(|(b, _)| b.len() >= 6) {
        let d = levenshtein(label, brand);
        if d > 0 && d <= if brand.len() >= 9 { 2 } else { 1 } {
            a.brand = Some((brand.to_string(), "typo"));
            break;
        }
    }
    a
}

/// Liste di phishing scaricate al massimo una volta l'ora.
/// (quando, URL di OpenPhish, domini di Phishing Army)
type Lists = (Instant, Vec<String>, Vec<String>);
static LISTS: Mutex<Option<Lists>> = Mutex::new(None);

/// (URL di OpenPhish, domini di Phishing Army). `None` se nessuna lista è raggiungibile.
fn phishing_lists() -> Option<(Vec<String>, Vec<String>)> {
    if let Ok(g) = LISTS.lock()
        && let Some((t, u, d)) = g.as_ref()
        && t.elapsed() < Duration::from_secs(3600)
    {
        return Some((u.clone(), d.clone()));
    }
    let get = |url: &str| http().get(url).timeout(Duration::from_secs(20)).send().ok().filter(|r| r.status().is_success()).and_then(|r| r.text().ok());
    let urls: Option<Vec<String>> = get("https://openphish.com/feed.txt").map(|t| t.lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty()).collect());
    let domains: Option<Vec<String>> = get("https://phishing.army/download/phishing_army_blocklist.txt")
        .map(|t| t.lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect());
    if urls.is_none() && domains.is_none() {
        return None;
    }
    let (u, d) = (urls.unwrap_or_default(), domains.unwrap_or_default());
    if let Ok(mut g) = LISTS.lock() {
        *g = Some((Instant::now(), u.clone(), d.clone()));
    }
    Some((u, d))
}

pub(crate) fn listed(url: &str, host: &str, urls: &[String], domains: &[String]) -> bool {
    let u = url.to_lowercase();
    let u = u.trim_end_matches('/');
    urls.iter().any(|x| x.trim_end_matches('/') == u || reqwest::Url::parse(x).ok().and_then(|p| p.host_str().map(|h| h == host)).unwrap_or(false))
        || domains.iter().any(|d| d == host)
}

/// Data di registrazione del dominio da RDAP.
fn registered(domain: &str) -> Option<chrono::NaiveDate> {
    let v: serde_json::Value = http().get(format!("https://rdap.org/domain/{domain}")).timeout(Duration::from_secs(15)).send().ok()?.json().ok()?;
    let date = v["events"].as_array()?.iter().find(|e| e["eventAction"].as_str() == Some("registration"))?["eventDate"].as_str()?.get(..10)?.to_string();
    chrono::NaiveDate::parse_from_str(&date, "%Y-%m-%d").ok()
}

/// Pagine di uscita che contengono la destinazione in un parametro (es. google.com/url?q=…):
/// (host, inizio del percorso, parametri).
fn wrapper_params(host: &str, path: &str) -> &'static [&'static str] {
    let h = host.trim_start_matches("www.");
    let google = h.starts_with("google.") && registrable(h).starts_with("google.");
    match () {
        _ if google && path.starts_with("/url") => &["q", "url"],
        _ if matches!(h, "l.facebook.com" | "lm.facebook.com" | "l.messenger.com") && path.starts_with("/l.php") => &["u"],
        _ if h == "l.instagram.com" => &["u"],
        _ if h == "youtube.com" && path.starts_with("/redirect") => &["q"],
        _ if h == "out.reddit.com" => &["url"],
        _ => &[],
    }
}

/// Destinazione nascosta in una pagina di uscita, letta dal link senza contattare nessuno.
pub(crate) fn unwrap(url: &reqwest::Url) -> Option<reqwest::Url> {
    let host = url.host_str()?.to_lowercase();
    let params = wrapper_params(&host, url.path());
    params.iter().find_map(|p| url.query_pairs().find(|(k, _)| k == p).and_then(|(_, v)| normalize(&v)))
}

/// Destinazione scritta nella pagina: meta refresh o, nelle pagine piccole fatte apposta,
/// redirect in JavaScript.
pub(crate) fn page_redirect(body: &str) -> Option<String> {
    let low = body.to_ascii_lowercase();
    let mut found = None;
    if let Some(i) = low.find("http-equiv=\"refresh\"").or_else(|| low.find("http-equiv='refresh'")).or_else(|| low.find("http-equiv=refresh")) {
        // cerca "url=" nel tag <meta> che contiene http-equiv
        let start = low[..i].rfind('<').unwrap_or(0);
        let end = low[i..].find('>').map(|e| i + e).unwrap_or(low.len());
        if let Some(u) = low[start..end].find("url=") {
            let from = start + u + 4;
            let rest = &body[from..end];
            let stop = rest.find(['"', '\'', ' ', '>']).unwrap_or(rest.len());
            found = Some(rest[..stop].to_string());
        }
    }
    if found.is_none() && body.len() < 8000 {
        for key in ["location.replace(", "location.assign(", "location.href=", "location.href =", "location=", "location ="] {
            if let Some(i) = low.find(key) {
                let rest = body[i + key.len()..].trim_start();
                let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else { continue };
                let rest = &rest[1..];
                if let Some(e) = rest.find(q) {
                    let v = &rest[..e];
                    if v.starts_with("http") {
                        found = Some(v.to_string());
                        break;
                    }
                }
            }
        }
    }
    let v = found?;
    let mut v = v.replace("\\/", "/").replace("&amp;", "&");
    for (from, to) in [("\\x2f", "/"), ("\\x2F", "/"), ("\\u002f", "/"), ("\\u002F", "/"), ("\\x3d", "="), ("\\x3D", "="), ("\\x26", "&"), ("\\u0026", "&")] {
        v = v.replace(from, to);
    }
    Some(v)
}

/// Segue i passaggi di un link accorciato fino alla destinazione. Si contattano solo gli
/// accorciatori e i siti ufficiali delle aziende (es. google.com): il primo sito sconosciuto
/// è la destinazione e non viene aperto.
fn expand(start: &reqwest::Url) -> Vec<reqwest::Url> {
    let mut chain = vec![start.clone()];
    let Ok(client) = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("Mozilla/5.0 (compatible; BoxSentry/", env!("CARGO_PKG_VERSION"), ")"))
        .build()
    else {
        return chain;
    };
    for _ in 0..8 {
        let cur = chain.last().expect("catena non vuota").clone();
        if let Some(inner) = unwrap(&cur) {
            chain.push(inner);
            continue;
        }
        let a = analyze(&cur);
        if !a.shortener && !a.official {
            break;
        }
        let Ok(resp) = client.get(cur.as_str()).send() else { break };
        let loc = match resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) {
            Some(l) => Some(l.to_string()),
            None if resp.status().is_success() => resp.text().ok().and_then(|b| page_redirect(&b)),
            None => None,
        };
        let Some(next) = loc.and_then(|l| cur.join(l.trim()).ok()).filter(|n| n.host_str().is_some() && *n != cur) else { break };
        chain.push(next);
    }
    chain
}

pub fn check(input: &str) -> Vec<Finding> {
    let Some(mut url) = normalize(input) else {
        return vec![f(Severity::Info, tr!("link.invalid"))];
    };
    let mut out = Vec::new();
    let mut a = analyze(&url);
    if a.shortener || unwrap(&url).is_some() {
        let chain = expand(&url);
        if chain.len() > 1 {
            let dest = chain.last().expect("catena non vuota").clone();
            let mut detail = tr!("link.short.detail", url = dest.as_str());
            if chain.len() > 2 {
                detail.push_str("\n\n");
                detail.push_str(&chain[..chain.len() - 1].iter().map(|u| format!("• {u}")).collect::<Vec<_>>().join("\n"));
            }
            out.push(f(Severity::Info, tr!("link.short.title")).detail(detail));
            url = dest;
            a = analyze(&url);
        }
        if a.shortener {
            out.push(f(Severity::Info, tr!("link.short.unknown")).advice(tr!("link.short.a1")));
        }
    }
    let shown = format!("{} ({})", a.host, tr!("link.domain", domain = a.domain));

    let (lists, reg) = std::thread::scope(|s| {
        let lists = s.spawn(phishing_lists);
        let reg = s.spawn(|| (!a.ip_host).then(|| registered(&a.domain)).flatten());
        (lists.join().ok().flatten(), reg.join().ok().flatten())
    });
    if let Some((urls, domains)) = &lists
        && listed(url.as_str(), &a.host, urls, domains)
    {
        out.push(f(Severity::Critical, tr!("link.listed.title")).detail(tr!("link.listed.detail", host = shown)).advice(tr!("link.a_dont")).advice(tr!("link.a_report")));
    }
    if let Some((brand, kind)) = &a.brand {
        let key = if *kind == "typo" { "link.brand.typo" } else { "link.brand.name" };
        out.push(f(Severity::Warning, tr!(key, brand = brand)).detail(tr!("link.brand.detail", host = shown)).advice(tr!("link.a_dont")).advice(tr!("link.a_official")));
    }
    if a.punycode {
        out.push(f(Severity::Warning, tr!("link.puny.title")).detail(tr!("link.puny.detail", host = a.host)).advice(tr!("link.a_dont")));
    }
    if a.ip_host {
        out.push(f(Severity::Warning, tr!("link.ip.title")).detail(tr!("link.ip.detail")).advice(tr!("link.a_dont")));
    }
    if a.userinfo {
        out.push(f(Severity::Warning, tr!("link.userinfo.title")).detail(tr!("link.userinfo.detail", host = a.host)).advice(tr!("link.a_dont")));
    }
    if let Some(date) = reg {
        let days = (chrono::Local::now().date_naive() - date).num_days();
        if days < 30 {
            out.push(f(Severity::Warning, tr!("link.young.title", days = days.max(0))).detail(tr!("link.young.detail", domain = a.domain, date = date.format("%d/%m/%Y"))).advice(tr!("link.a_dont")));
        } else if days < 180 {
            out.push(f(Severity::Info, tr!("link.recent.title", date = date.format("%d/%m/%Y"))).detail(tr!("link.recent.detail")));
        }
    }
    if a.http {
        out.push(f(Severity::Info, tr!("link.http.title")).detail(tr!("link.http.detail")));
    }
    if a.many_subdomains {
        out.push(f(Severity::Info, tr!("link.subdomains.title")).detail(tr!("link.subdomains.detail", host = a.host)));
    }
    let danger = out.iter().any(|x| x.severity >= Severity::Warning);
    if !danger {
        let mut ok = f(Severity::Ok, tr!("link.ok.title")).detail(tr!("link.ok.detail", host = shown));
        if lists.is_none() {
            ok = ok.advice(tr!("link.lists_down"));
        }
        out.push(ok.advice(tr!("link.a_care")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn an(s: &str) -> LocalAnalysis {
        analyze(&normalize(s).unwrap())
    }

    #[test]
    fn dominio_registrabile() {
        assert_eq!(registrable("login.poste.it.verifica-conto.xyz"), "verifica-conto.xyz");
        assert_eq!(registrable("www.amazon.co.uk"), "amazon.co.uk");
        assert_eq!(registrable("agenziaentrate.gov.it"), "agenziaentrate.gov.it");
        assert_eq!(registrable("poste.it"), "poste.it");
    }

    #[test]
    fn analisi_locale() {
        assert_eq!(an("https://www.poste.it/accedi").brand, None);
        assert_eq!(an("https://areariservata.poste.it").brand, None);
        assert_eq!(an("https://poste-italiane-verifica.com/login").brand, Some(("poste".into(), "name")));
        assert_eq!(an("http://login.poste.it.sicurezza-acc.xyz").brand, Some(("poste".into(), "name")));
        assert_eq!(an("https://paypa1.com").brand, Some(("paypal".into(), "typo")));
        assert_eq!(an("https://timeout.com").brand, None);
        assert_eq!(an("https://tim-offerta-bonus.top").brand, Some(("tim".into(), "name")));
        assert!(an("https://xn--pypal-4ve.com").punycode);
        assert!(an("http://192.168.1.20/login").ip_host);
        assert!(an("https://www.paypal.com@evil.example").userinfo);
        assert!(an("http://example.org").http);
        assert!(an("bit.ly/abc").shortener);
        assert!(valid("bit.ly/abc") && !valid("ciao come stai") && !valid("localhost"));
    }

    #[test]
    fn liste() {
        let urls = vec!["https://evil.example/pp/login".to_string()];
        let doms = vec!["bad.example".to_string()];
        assert!(listed("https://evil.example/other", "evil.example", &urls, &doms));
        assert!(listed("https://bad.example/", "bad.example", &urls, &doms));
        assert!(!listed("https://good.example/", "good.example", &urls, &doms));
    }

    #[test]
    fn accorciatori_e_pagine_di_uscita() {
        let g = an("https://share.google/shXwEW57Ya94MOr");
        assert!(g.shortener && g.official && g.brand.is_none());
        assert!(an("https://goo.gl/maps/abc").shortener);
        assert!(an("https://www.google.it/search?q=x").official);
        assert!(!an("https://google-verifica.com").official);
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert_eq!(unwrap(&u("https://www.google.com/url?q=https%3A%2F%2Fevil.example%2Fx&sa=D")).unwrap().host_str(), Some("evil.example"));
        assert_eq!(unwrap(&u("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example%2F&h=AT0")).unwrap().host_str(), Some("evil.example"));
        assert!(unwrap(&u("https://www.google.com/search?q=ciao")).is_none());
        assert!(unwrap(&u("https://google-finto.example/url?q=https://x.example")).is_none());
        assert_eq!(page_redirect(r#"<html><head><meta http-equiv="refresh" content="0; url=https://evil.example/a?b=1&amp;c=2"></head></html>"#).as_deref(), Some("https://evil.example/a?b=1&c=2"));
        assert_eq!(page_redirect(r#"<script>window.location.replace("https:\/\/evil.example\/p");</script>"#).as_deref(), Some("https://evil.example/p"));
        assert!(page_redirect("<html>niente</html>").is_none());
    }
}
