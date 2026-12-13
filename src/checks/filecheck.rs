//! Controllo di un file scaricato: BoxSentry calcola le impronte del file (SHA-256, SHA-1) sul
//! computer e cerca solo l'impronta in archivi pubblici:
//! * Team Cymru Malware Hash Registry (tramite DNS cifrato): file riconosciuti come malware e
//!   percentuale di antivirus che li rilevano;
//! * CIRCL hashlookup: file noti e legittimi (programmi e librerie ufficiali).
//!
//! Il file non viene mai inviato.

use std::io::Read;
use std::path::Path;

use sha1::Digest;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

/// (SHA-256, SHA-1) in esadecimale, leggendo il file a blocchi.
pub fn hashes(path: &Path) -> std::io::Result<(String, String)> {
    let mut file = std::fs::File::open(path)?;
    let (mut s256, mut s1) = (sha2::Sha256::new(), sha1::Sha1::new());
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        s256.update(&buf[..n]);
        s1.update(&buf[..n]);
    }
    Ok((hex::encode(s256.finalize()), hex::encode(s1.finalize())))
}

/// Risposta del Malware Hash Registry: "1221154281 53" → (data, percentuale di rilevamento).
pub(crate) fn parse_mhr(txt: &str) -> Option<(chrono::NaiveDate, u32)> {
    let mut it = txt.trim_matches('"').split_whitespace();
    let ts: i64 = it.next()?.parse().ok()?;
    let pct: u32 = it.next()?.parse().ok()?;
    Some((chrono::DateTime::from_timestamp(ts, 0)?.date_naive(), pct))
}

/// `Some(Some(..))` = malware noto, `Some(None)` = non presente, `None` = servizio non raggiungibile.
fn mhr(sha1: &str) -> Option<Option<(chrono::NaiveDate, u32)>> {
    for base in ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"] {
        let Ok(resp) = http().get(format!("{base}?name={sha1}.malware.hash.cymru.com&type=TXT")).header("Accept", "application/dns-json").send() else { continue };
        let Ok(v) = resp.json::<serde_json::Value>() else { continue };
        match v["Status"].as_u64() {
            Some(0) | Some(3) => {
                let txt = v["Answer"].as_array().into_iter().flatten().filter_map(|a| a["data"].as_str()).next().map(String::from);
                return Some(txt.and_then(|t| parse_mhr(&t)));
            }
            _ => continue,
        }
    }
    None
}

/// File noto e legittimo secondo CIRCL hashlookup: nome e prodotto, se presenti.
fn known_good(sha256: &str) -> Option<String> {
    let resp = http().get(format!("https://hashlookup.circl.lu/lookup/sha256/{sha256}")).header("Accept", "application/json").send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: serde_json::Value = resp.json().ok()?;
    let name = v["FileName"].as_str().unwrap_or("");
    let product = v["ProductCode"]["ProductName"].as_str().or(v["parents"][0]["ProductName"].as_str()).unwrap_or("");
    Some([name, product].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" — "))
}

pub fn check(path_str: &str) -> Vec<Finding> {
    let path = Path::new(path_str);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path_str.to_string());
    let (sha256, sha1) = match hashes(path) {
        Ok(h) => h,
        Err(e) => return vec![f(Severity::Info, tr!("file.error", error = e))],
    };
    let vt = tr!("file.a_vt", url = format!("https://www.virustotal.com/gui/file/{sha256}"));
    let ids = tr!("file.hashes", name = name, sha256 = sha256);
    let (bad, good) = std::thread::scope(|s| {
        let bad = s.spawn(|| mhr(&sha1));
        let good = s.spawn(|| known_good(&sha256));
        (bad.join().ok().flatten(), good.join().ok().flatten())
    });
    match bad {
        Some(Some((date, pct))) => vec![
            f(Severity::Critical, tr!("file.malware.title", pct = pct))
                .detail(format!("{}\n\n{}", tr!("file.malware.detail", date = date.format("%d/%m/%Y")), ids))
                .advice(tr!("file.malware.a1"))
                .advice(tr!("file.malware.a2"))
                .advice(vt),
        ],
        _ if good.is_some() => vec![f(Severity::Ok, tr!("file.known.title")).detail(format!("{}\n\n{}", good.unwrap_or_default(), ids))],
        Some(None) => vec![f(Severity::Ok, tr!("file.clean.title")).detail(format!("{}\n\n{}", tr!("file.clean.detail"), ids)).advice(vt).advice(tr!("file.a_source"))],
        None => vec![f(Severity::Info, tr!("file.unavailable")).detail(ids).advice(vt)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn impronte_e_risposte() {
        let p = std::env::temp_dir().join("boxsentry-test-hash.txt");
        std::fs::write(&p, b"abc").unwrap();
        let (s256, s1) = hashes(&p).unwrap();
        assert_eq!(s256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(s1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        let (d, pct) = parse_mhr("\"1221154281 53\"").unwrap();
        assert_eq!((d.format("%Y").to_string(), pct), ("2008".to_string(), 53));
        assert!(parse_mhr("").is_none());
    }
}
