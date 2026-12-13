//! Controlli specifici per macOS.

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    let mut out = updates();
    out.extend([filevault(), firewall(), sip(), gatekeeper(), xprotect()].into_iter().flatten());
    out
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn updates() -> Vec<Finding> {
    let Some(s) = run("softwareupdate", &["-l"]) else { return vec![] };
    let current = run("sw_vers", &["-productVersion"])
        .and_then(|v| v.trim().split('.').next().and_then(|m| m.parse().ok()))
        .unwrap_or(0);
    let (pending, major) = super::split_mac_updates(&s, current);
    let mut out = vec![if pending.is_empty() {
        f(Severity::Ok, tr!("mac.updates.ok"))
    } else {
        f(Severity::Warning, tr!("mac.updates.title"))
            .detail(pending.join(", "))
            .advice(tr!("mac.updates.a1"))
            .advice(tr!("mac.updates.a2"))
    }];
    // Il passaggio a una nuova versione principale non è urgente: si segnala come informazione.
    for name in major {
        out.push(
            f(Severity::Info, tr!("mac.major.title", name = name))
                .detail(tr!("mac.major.detail"))
                .advice(tr!("mac.major.a1")),
        );
    }
    out
}

fn filevault() -> Option<Finding> {
    let s = run("fdesetup", &["status"])?;
    Some(if s.contains("FileVault is On") {
        f(Severity::Ok, tr!("mac.filevault.ok"))
    } else {
        f(Severity::Critical, tr!("mac.filevault.title"))
            .detail(tr!("sys.disk_unencrypted.detail"))
            .advice(tr!("mac.filevault.a1"))
            .advice(tr!("mac.filevault.a2"))
    })
}

fn firewall() -> Option<Finding> {
    let s = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.firewall.ok"))
    } else {
        f(Severity::Warning, tr!("mac.firewall.title")).advice(tr!("mac.firewall.a1"))
    })
}

/// XProtect, l'antimalware integrato: Apple ne aggiorna le firme in automatico. Se sono ferme da
/// molto tempo, gli aggiornamenti automatici dei dati di sicurezza sono spenti.
fn xprotect() -> Option<Finding> {
    let plist = ["/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist", "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())?;
    let version = run("defaults", &["read", plist.trim_end_matches(".plist"), "CFBundleShortVersionString"]).map(|s| s.trim().to_string()).unwrap_or_default();
    let modified = std::fs::metadata(plist).and_then(|m| m.modified()).ok()?;
    let days = std::time::SystemTime::now().duration_since(modified).map(|d| d.as_secs() / 86400).unwrap_or(0);
    Some(xprotect_verdict(&version, days))
}

pub(crate) fn xprotect_verdict(version: &str, days: u64) -> Finding {
    if days > 60 {
        f(Severity::Warning, tr!("mac.xprotect.old", days = days)).detail(tr!("mac.xprotect.detail", version = version)).advice(tr!("mac.xprotect.a1"))
    } else {
        f(Severity::Ok, tr!("mac.xprotect.ok")).detail(tr!("mac.xprotect.version", version = version, days = days))
    }
}

fn sip() -> Option<Finding> {
    let s = run("csrutil", &["status"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.sip.ok"))
    } else {
        f(Severity::Critical, tr!("mac.sip.title")).advice(tr!("mac.sip.a1"))
    })
}

fn gatekeeper() -> Option<Finding> {
    let s = run("spctl", &["--status"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.gatekeeper.ok"))
    } else {
        f(Severity::Warning, tr!("mac.gatekeeper.title"))
            .detail(tr!("mac.gatekeeper.detail"))
            .advice(tr!("mac.gatekeeper.a1"))
    })
}
