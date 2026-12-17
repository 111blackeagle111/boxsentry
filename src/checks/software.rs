//! Programmi installati: aggiornamenti in sospeso (winget, Homebrew) e vulnerabilità note
//! dei pacchetti Linux (OSV.dev, il database open source di vulnerabilità di Google).

#[cfg_attr(windows, allow(unused_imports))]
use std::collections::BTreeMap;

use crate::model::{Category, Finding, Severity};
use crate::tr;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    #[cfg(windows)]
    out.extend(winget());
    #[cfg(target_os = "macos")]
    out.extend(homebrew());
    #[cfg(target_os = "linux")]
    out.extend(osv_linux());
    out
}

// ---------------------------------------------------------------------------
// Windows: winget
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn winget() -> Option<Finding> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("winget")
        .args(["upgrade", "--accept-source-agreements", "--disable-interactivity"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let apps = parse_winget(&text)?;
    Some(if apps.is_empty() {
        f(Severity::Ok, tr!("soft.ok"))
    } else {
        list_finding(&apps, "winget upgrade --all")
    })
}

/// Legge la tabella di `winget upgrade`. Le intestazioni cambiano con la lingua di Windows,
/// quindi le colonne si ricavano dalla posizione delle parole nella riga d'intestazione.
/// Restituisce (nome, versione installata, versione disponibile).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_winget(text: &str) -> Option<Vec<(String, String, String)>> {
    // Le animazioni di avanzamento usano \r: si tiene solo l'ultima parte di ogni riga.
    let lines: Vec<String> = text.lines().map(|l| l.rsplit('\r').next().unwrap_or(l).to_string()).collect();
    let sep = lines.iter().position(|l| l.trim().len() > 10 && l.trim().chars().all(|c| c == '-'))?;
    let header: Vec<char> = lines.get(sep.checked_sub(1)?)?.chars().collect();
    // Inizio di ogni colonna (Nome, Id, Versione, Disponibile, Origine).
    let mut starts = Vec::new();
    for i in 0..header.len() {
        if !header[i].is_whitespace() && (i == 0 || header[i - 1].is_whitespace()) {
            starts.push(i);
        }
    }
    if starts.len() < 4 {
        return None;
    }
    let col = |row: &[char], n: usize| -> String {
        let a = starts[n].min(row.len());
        let b = starts.get(n + 1).copied().unwrap_or(row.len()).min(row.len());
        row[a..b].iter().collect::<String>().trim().to_string()
    };
    let mut apps = Vec::new();
    for line in &lines[sep + 1..] {
        let row: Vec<char> = line.chars().collect();
        if line.trim().is_empty() || row.len() < starts[3] {
            break; // fine della tabella (poi c'è il riepilogo)
        }
        let (name, version, available) = (col(&row, 0), col(&row, 2), col(&row, 3));
        if !name.is_empty() && !available.is_empty() {
            apps.push((name, version, available));
        }
    }
    Some(apps)
}

// ---------------------------------------------------------------------------
// macOS: Homebrew
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn homebrew() -> Option<Finding> {
    let brew = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"].into_iter().find(|p| std::path::Path::new(p).exists())?;
    let out = std::process::Command::new(brew)
        .args(["outdated", "--json=v2"])
        // Niente "brew update" automatico: richiederebbe troppo tempo durante il controllo.
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let mut apps = Vec::new();
    for kind in ["formulae", "casks"] {
        for p in v[kind].as_array().into_iter().flatten() {
            let name = p["name"].as_str().unwrap_or("?").to_string();
            let installed = p["installed_versions"].as_array().and_then(|a| a.last()).and_then(|x| x.as_str()).unwrap_or("?").to_string();
            let current = p["current_version"].as_str().unwrap_or("?").to_string();
            apps.push((name, installed, current));
        }
    }
    Some(if apps.is_empty() { f(Severity::Ok, tr!("soft.ok")) } else { list_finding(&apps, "brew upgrade") })
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn list_finding(apps: &[(String, String, String)], cmd: &str) -> Finding {
    const MAX: usize = 25;
    let mut lines: Vec<String> = apps.iter().take(MAX).map(|(n, a, b)| format!("• {n}: {a} → {b}")).collect();
    if apps.len() > MAX {
        lines.push(tr!("soft.more", n = apps.len() - MAX));
    }
    f(Severity::Warning, tr!(crate::i18n::plural("soft.title", apps.len()), n = apps.len()))
        .detail(lines.join("\n"))
        .advice(tr!("soft.a1", cmd = cmd))
        .advice(tr!("soft.a2"))
}

// ---------------------------------------------------------------------------
// Linux: vulnerabilità corrette dagli aggiornamenti in sospeso (OSV.dev)
// ---------------------------------------------------------------------------

/// Pacchetto da aggiornare: nome del pacchetto sorgente, versione installata e nuova.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Upgradable {
    pub source: String,
    pub installed: String,
    pub candidate: String,
}

/// Ecosistema OSV per la distribuzione in uso (es. "Debian:12", "Ubuntu:24.04:LTS").
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn osv_ecosystem(os_release: &str) -> Option<String> {
    let get = |k: &str| os_release.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).map(|v| v.trim().trim_matches('"').to_string());
    let id = get("ID")?;
    let version = get("VERSION_ID")?;
    match id.as_str() {
        "debian" => Some(format!("Debian:{}", version.split('.').next()?)),
        "ubuntu" | "pop" => {
            let lts = get("VERSION").is_some_and(|v| v.contains("LTS")) || version.ends_with(".04") && version.split('.').next()?.parse::<u32>().ok()? % 2 == 0;
            Some(if lts { format!("Ubuntu:{version}:LTS") } else { format!("Ubuntu:{version}") })
        }
        "alpine" => Some(format!("Alpine:v{}", version.split('.').take(2).collect::<Vec<_>>().join("."))),
        _ => None, // Fedora, Arch e altre non sono coperte da OSV
    }
}

/// Elenco di `apt list --upgradable`: "nome/suite nuova arch [upgradable from: vecchia]".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_apt_upgradable(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let (name, rest) = l.split_once('/')?;
            // rest = "suite nuova-versione arch [upgradable from: vecchia]"
            let candidate = rest.split_whitespace().nth(1)?.to_string();
            let installed = l.split("from: ").nth(1)?.trim_end_matches(']').trim().to_string();
            Some((name.to_string(), installed, candidate))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn upgradable_debian() -> Vec<Upgradable> {
    use crate::util::run;
    let list = parse_apt_upgradable(&run("apt", &["list", "--upgradable"]).unwrap_or_default());
    if list.is_empty() {
        return vec![];
    }
    // Nome del pacchetto sorgente (OSV usa quello: es. libssl3 → openssl).
    let names: Vec<&str> = list.iter().map(|(n, _, _)| n.as_str()).collect();
    let mut args = vec!["-W", "-f", "${Package} ${source:Package}\\n"];
    args.extend(names.iter().copied());
    let map: BTreeMap<String, String> = run("dpkg-query", &args)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(' ').map(|(a, b)| (a.to_string(), b.trim().to_string())))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    list.into_iter()
        .filter_map(|(name, installed, candidate)| {
            let source = map.get(&name).cloned().filter(|s| !s.is_empty()).unwrap_or(name);
            // Le versioni "+b1" sono ricompilazioni: per OSV conta la versione del sorgente.
            let clean = |v: String| v.split("+b").next().unwrap_or(&v).to_string();
            seen.insert(source.clone()).then(|| Upgradable { source, installed: clean(installed), candidate: clean(candidate) })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn upgradable_alpine() -> Vec<Upgradable> {
    // "nome-1.2.3-r0 < 1.2.4-r0"
    crate::util::run("apk", &["version", "-l", "<"])
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (left, cand) = l.split_once('<')?;
            let left = left.trim();
            // Il nome finisce dove inizia la versione: il penultimo "-" prima di "rX".
            let mut idx = left.rfind('-')?;
            idx = left[..idx].rfind('-')?;
            Some(Upgradable { source: left[..idx].to_string(), installed: left[idx + 1..].to_string(), candidate: cand.trim().to_string() })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn osv_linux() -> Option<Finding> {
    let rel = std::fs::read_to_string("/etc/os-release").ok()?;
    osv_for_release(&rel, osv_for_ecosystem)
}

#[cfg(target_os = "linux")]
fn osv_for_release(rel: &str, scan: impl FnOnce(&str) -> Option<Finding>) -> Option<Finding> {
    match osv_ecosystem(rel) {
        Some(eco) => scan(&eco),
        None => Some(f(Severity::Info, tr!("soft.osv.skipped_distro"))),
    }
}

#[cfg(target_os = "linux")]
fn osv_for_ecosystem(eco: &str) -> Option<Finding> {
    let pkgs = if eco.starts_with("Alpine") { upgradable_alpine() } else { upgradable_debian() };
    if pkgs.is_empty() {
        return None; // nessun aggiornamento: lo dice già il controllo degli aggiornamenti
    }
    let fixed = osv_fixed_by_update(eco, &pkgs)?;
    if fixed.is_empty() {
        return None;
    }
    let total: usize = fixed.values().map(Vec::len).sum();
    let many = tr!("soft.osv.many");
    let mut rows: Vec<(&String, &Vec<String>)> = fixed.iter().collect();
    // In cima i pacchetti con l'elenco troncato (es. il kernel), poi quelli con più falle.
    rows.sort_by_key(|r| (!r.1.is_empty(), std::cmp::Reverse(r.1.len())));
    let lines: Vec<String> = rows
        .iter()
        .take(15)
        .map(|(p, ids)| {
            if ids.is_empty() {
                return format!("• {p}: {many}");
            }
            let sample: Vec<&str> = ids.iter().take(3).map(|s| s.as_str()).collect();
            let more = if ids.len() > 3 { format!(" +{}", ids.len() - 3) } else { String::new() };
            format!("• {p}: {}{more}", sample.join(", "))
        })
        .collect();
    let sev = if total >= 10 || fixed.values().any(Vec::is_empty) { Severity::Critical } else { Severity::Warning };
    Some(
        f(sev, tr!("soft.osv.title", n = total, p = fixed.len()))
            .detail(format!("{}\n{}", tr!("soft.osv.detail"), lines.join("\n")))
            .advice(tr!("soft.osv.a1")),
    )
}

/// Vulnerabilità presenti nella versione installata ma non in quella nuova: sono quelle che
/// l'aggiornamento corregge davvero. Si ignorano così le falle ancora senza correzione.
#[cfg(target_os = "linux")]
fn osv_fixed_by_update(eco: &str, pkgs: &[Upgradable]) -> Option<BTreeMap<String, Vec<String>>> {
    use serde_json::{json, Value};
    let client = crate::util::http();
    // Per ogni pacchetto: elenco degli ID e se l'elenco è troncato (OSV ne restituisce al
    // massimo 1000 per volta: succede col kernel).
    let query = |pick: &dyn Fn(&Upgradable) -> &str| -> Option<Vec<(Vec<String>, bool)>> {
        let mut all = Vec::new();
        for chunk in pkgs.chunks(500) {
            let body = json!({"queries": chunk.iter().map(|p| json!({"package": {"name": p.source, "ecosystem": eco}, "version": pick(p)})).collect::<Vec<_>>()});
            let v: Value = client.post("https://api.osv.dev/v1/querybatch").json(&body).send().ok()?.json().ok()?;
            for r in v["results"].as_array()? {
                let ids = r["vulns"].as_array().map(|a| a.iter().filter_map(|x| x["id"].as_str().map(String::from)).collect()).unwrap_or_default();
                all.push((ids, r["next_page_token"].as_str().is_some_and(|t| !t.is_empty())));
            }
        }
        Some(all)
    };
    let before = query(&|p| p.installed.as_str())?;
    let after = query(&|p| p.candidate.as_str())?;
    Some(fixed_between(pkgs, &before, &after))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn fixed_between(pkgs: &[Upgradable], before: &[(Vec<String>, bool)], after: &[(Vec<String>, bool)]) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (i, p) in pkgs.iter().enumerate() {
        let (Some((b, b_trunc)), Some((a, a_trunc))) = (before.get(i), after.get(i)) else { continue };
        if *b_trunc || *a_trunc {
            // Elenco troppo lungo per confrontarlo: si segnala il pacchetto senza numeri.
            if !b.is_empty() {
                out.insert(p.source.clone(), vec![]);
            }
            continue;
        }
        // Lo stesso problema compare come CVE e come bollettino (USN, DSA…): si contano le CVE.
        let fixed: Vec<&String> = b.iter().filter(|id| !a.contains(id)).collect();
        let cves: Vec<String> = fixed.iter().filter(|id| id.contains("CVE-")).map(|id| id[id.find("CVE-").unwrap_or(0)..].to_string()).collect();
        let list = if cves.is_empty() { fixed.into_iter().cloned().collect() } else { cves };
        if !list.is_empty() {
            out.insert(p.source.clone(), list);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winget_tabella_localizzata() {
        let text = "   - \r   \\ \r\
Nome                          ID                         Versione     Disponibile  Origine\n\
-----------------------------------------------------------------------------------------\n\
Mozilla Firefox (x64 it)      Mozilla.Firefox            161.0.1      162.0        winget\n\
7-Zip 24.08 (x64)             7zip.7zip                  24.08        25.01        winget\n\
2 aggiornamenti disponibili.\n";
        let apps = parse_winget(text).unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0], ("Mozilla Firefox (x64 it)".into(), "161.0.1".into(), "162.0".into()));
        assert_eq!(apps[1].2, "25.01");
        assert_eq!(parse_winget("Nessun aggiornamento disponibile.").map(|a| a.len()), None);
    }

    #[test]
    fn apt_ed_ecosistemi() {
        let t = "Listing...\nlibssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n";
        assert_eq!(parse_apt_upgradable(t), vec![("libssl3t64".into(), "3.0.13-0ubuntu3.4".into(), "3.0.13-0ubuntu3.5".into())]);
        assert_eq!(osv_ecosystem("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.3 LTS (Noble Numbat)\"\n").as_deref(), Some("Ubuntu:24.04:LTS"));
        assert_eq!(osv_ecosystem("ID=ubuntu\nVERSION_ID=\"25.10\"\n").as_deref(), Some("Ubuntu:25.10"));
        assert_eq!(osv_ecosystem("ID=debian\nVERSION_ID=\"12\"\n").as_deref(), Some("Debian:12"));
        assert_eq!(osv_ecosystem("ID=alpine\nVERSION_ID=3.20.3\n").as_deref(), Some("Alpine:v3.20"));
        assert_eq!(osv_ecosystem("ID=fedora\nVERSION_ID=44\n"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn neon_segnala_controllo_non_eseguito_senza_penalita() {
        let rel = "ID=neon\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\n";
        let finding = osv_for_release(rel, |_| panic!("OSV must not run for Neon")).unwrap();
        assert_eq!(finding.category, Category::System);
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(finding.title, tr!("soft.osv.skipped_distro"));
        assert_eq!(crate::model::score(&[&finding]), 100);
        assert!(crate::report::html(&[&finding]).contains(&finding.title));
        assert!(crate::report::text(&[&finding]).contains(&finding.title));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ubuntu_mantiene_il_controllo_osv() {
        let rel = "ID=ubuntu\nVERSION_ID=\"24.04\"\n";
        let finding = osv_for_release(rel, |eco| {
            assert_eq!(eco, "Ubuntu:24.04:LTS");
            None // nessuna vulnerabilità corretta dagli aggiornamenti disponibili
        });
        assert!(finding.is_none());
    }

    #[test]
    fn solo_falle_corrette() {
        let up = |n: &str| Upgradable { source: n.into(), installed: "1".into(), candidate: "2".into() };
        let p = vec![up("openssl"), up("linux"), up("zlib")];
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let before = vec![
            (ids(&["UBUNTU-CVE-2026-1", "UBUNTU-CVE-2026-2", "USN-9000-1"]), false),
            (ids(&["UBUNTU-CVE-2020-1"]), true),
            (ids(&["UBUNTU-CVE-2026-9"]), false),
        ];
        // CVE-2026-2 non ha ancora una correzione; zlib non ha falle corrette dall'aggiornamento.
        let after = vec![(ids(&["UBUNTU-CVE-2026-2"]), false), (ids(&["UBUNTU-CVE-2020-1"]), true), (ids(&["UBUNTU-CVE-2026-9"]), false)];
        let r = fixed_between(&p, &before, &after);
        assert_eq!(r.get("openssl").unwrap(), &vec!["CVE-2026-1".to_string()]);
        assert_eq!(r.get("linux").unwrap(), &Vec::<String>::new());
        assert!(!r.contains_key("zlib"));
    }
}
