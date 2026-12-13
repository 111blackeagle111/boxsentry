//! Controlli specifici per Linux.

use std::path::Path;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    [
        updates(),
        flatpak_updates(),
        snap_updates(),
        auto_updates(),
        reboot_required(),
        firewall(),
        encryption(),
        secure_boot(),
        mac_framework(),
        cpu_vulnerabilities(),
        ssh(),
        firmware(),
        sudo_nopasswd(),
        writable_path(),
    ]
        .into_iter()
        .flatten()
        .collect()
}

/// Aggiornamenti automatici di sicurezza attivi davvero (non solo installati).
fn auto_updates() -> Option<Finding> {
    let enabled_timer = |t: &str| run("systemctl", &["is-enabled", t]).is_some_and(|s| s.trim() == "enabled");
    let on = if Path::new("/usr/bin/unattended-upgrade").exists() {
        // Debian/Ubuntu: il pacchetto c'è, ma deve essere acceso in 20auto-upgrades.
        // I file vengono letti in ordine alfabetico, come fa APT.
        let mut files: Vec<_> = std::fs::read_dir("/etc/apt/apt.conf.d").map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        files.sort();
        let conf = files.iter().map(|p| std::fs::read_to_string(p).unwrap_or_default()).collect::<Vec<_>>().join("\n");
        apt_unattended_on(&conf)
    } else if has("dnf") {
        enabled_timer("dnf-automatic.timer") || enabled_timer("dnf5-automatic.timer") || enabled_timer("dnf-automatic-install.timer")
    } else {
        return None; // altre distribuzioni: nessun metodo standard da verificare
    };
    Some(if on {
        f(Severity::Ok, tr!("linux.auto.ok"))
    } else {
        f(Severity::Info, tr!("linux.auto.title")).detail(tr!("linux.auto.detail")).advice(tr!(if has("dnf") { "linux.auto.a_dnf" } else { "linux.auto.a_apt" }))
    })
}

/// `APT::Periodic::Unattended-Upgrade "1";` (l'ultima impostazione letta vince).
fn apt_unattended_on(conf: &str) -> bool {
    conf.lines()
        .rfind(|l| l.trim_start().starts_with("APT::Periodic::Unattended-Upgrade"))
        .is_some_and(|l| l.contains("\"1\"") || l.contains("\"always\""))
}

/// AppArmor o SELinux: limitano cosa può fare un programma anche se viene compromesso.
fn mac_framework() -> Option<Finding> {
    let apparmor = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled").is_ok_and(|s| s.trim() == "Y");
    let selinux = std::fs::read_to_string("/sys/fs/selinux/enforce").ok().map(|s| s.trim().to_string());
    Some(match (apparmor, selinux.as_deref()) {
        (_, Some("1")) => f(Severity::Ok, tr!("linux.mac.ok", name = "SELinux")),
        (_, Some("0")) => f(Severity::Warning, tr!("linux.selinux.permissive")).detail(tr!("linux.selinux.permissive.detail")).advice(tr!("linux.selinux.a1")),
        (true, _) => f(Severity::Ok, tr!("linux.mac.ok", name = "AppArmor")),
        _ => f(Severity::Info, tr!("linux.mac.none")).detail(tr!("linux.mac.none.detail")),
    })
}

/// Difese del kernel contro le falle dei processori (Spectre, Meltdown e simili).
fn cpu_vulnerabilities() -> Option<Finding> {
    let rd = std::fs::read_dir("/sys/devices/system/cpu/vulnerabilities").ok()?;
    let mut vulnerable: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let state = std::fs::read_to_string(e.path()).ok()?;
            state.trim().starts_with("Vulnerable").then(|| format!("• {}: {}", e.file_name().to_string_lossy(), state.trim()))
        })
        .collect();
    vulnerable.sort();
    Some(if vulnerable.is_empty() {
        f(Severity::Ok, tr!("linux.cpu.ok"))
    } else {
        f(Severity::Warning, tr!(crate::i18n::plural("linux.cpu.title", vulnerable.len()), n = vulnerable.len()))
            .detail(vulnerable.join("\n"))
            .advice(tr!("linux.cpu.a1"))
            .advice(tr!("linux.cpu.a2"))
    })
}

/// App e runtime Flatpak con un aggiornamento disponibile (utente e sistema).
fn flatpak_updates() -> Option<Finding> {
    if !has("flatpak") {
        return None;
    }
    let s = run("flatpak", &["remote-ls", "--updates", "--columns=application"])?;
    let count = count_flatpak(&s);
    (count > 0).then(|| {
        f(Severity::Warning, tr!("linux.flatpak.title"))
            .detail(tr!("linux.flatpak.detail", count = count))
            .advice(tr!("linux.flatpak.a1"))
    })
}

/// Snap con un aggiornamento disponibile.
fn snap_updates() -> Option<Finding> {
    if !has("snap") {
        return None;
    }
    let s = run("snap", &["refresh", "--list"])?;
    let count = count_snap(&s);
    (count > 0).then(|| {
        f(Severity::Warning, tr!("linux.snap.title"))
            .detail(tr!("linux.snap.detail", count = count))
            .advice(tr!("linux.snap.a1"))
    })
}

/// Righe con un identificativo Flatpak (es. org.mozilla.firefox); ignora avvisi ed errori.
fn count_flatpak(s: &str) -> usize {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains(' ') && l.matches('.').count() >= 2)
        .count()
}

/// Righe della tabella di `snap refresh --list`, senza l'intestazione.
fn count_snap(s: &str) -> usize {
    let mut lines = s.lines().filter(|l| !l.trim().is_empty());
    match lines.next() {
        Some(h) if h.starts_with("Name") => lines.count(),
        _ => 0, // "All snaps up to date." o un errore
    }
}


fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn has(cmd: &str) -> bool {
    run("sh", &["-c", &format!("command -v {cmd}")]).is_some_and(|s| !s.trim().is_empty())
}

fn updates() -> Option<Finding> {
    // Numero di aggiornamenti disponibili (senza permessi di amministratore).
    let (count, cmd) = if Path::new("/usr/lib/update-notifier/apt-check").exists() {
        // apt-check scrive "aggiornamenti;aggiornamenti_sicurezza" su stderr.
        let s = run("/usr/lib/update-notifier/apt-check", &[])?;
        let n = s.trim().split(';').next()?.parse::<usize>().ok()?;
        (n, "sudo apt update && sudo apt upgrade")
    } else if has("apt") {
        let s = run("apt", &["list", "--upgradable"])?;
        (s.lines().filter(|l| l.contains("[upgradable")).count(), "sudo apt update && sudo apt upgrade")
    } else if has("dnf") {
        let s = run("dnf", &["-q", "check-update", "--refresh"])?;
        (s.lines().filter(|l| l.split_whitespace().count() == 3).count(), "sudo dnf upgrade --refresh")
    } else if has("checkupdates") {
        let s = run("checkupdates", &[])?;
        (s.lines().filter(|l| l.contains("->")).count(), "sudo pacman -Syu")
    } else {
        return None;
    };
    Some(if count == 0 {
        f(Severity::Ok, tr!("linux.updates.ok"))
    } else {
        f(Severity::Warning, tr!("linux.updates.title"))
            .detail(tr!("linux.updates.detail", count = count))
            .advice(tr!("linux.updates.a1", cmd = cmd))
            .advice(tr!("linux.updates.a2"))
    })
}

fn reboot_required() -> Option<Finding> {
    Path::new("/var/run/reboot-required").exists().then(|| {
        f(Severity::Warning, tr!("linux.reboot.title"))
            .detail(tr!("linux.reboot.detail"))
            .advice(tr!("linux.reboot.a1"))
    })
}

fn firewall() -> Option<Finding> {
    let active = |svc: &str| run("systemctl", &["is-active", svc]).is_some_and(|s| s.trim() == "active");
    let on = active("ufw") || active("firewalld") || active("nftables");
    Some(if on {
        f(Severity::Ok, tr!("linux.firewall.ok"))
    } else {
        f(Severity::Warning, tr!("linux.firewall.title"))
            .detail(tr!("linux.firewall.detail"))
            .advice(tr!("linux.firewall.a1"))
            .advice(tr!("linux.firewall.a2"))
    })
}

fn encryption() -> Option<Finding> {
    let s = run("lsblk", &["-r", "-o", "TYPE,FSTYPE"])?;
    let encrypted = s.lines().any(|l| l.starts_with("crypt") || l.contains("crypto_LUKS"));
    Some(if encrypted {
        f(Severity::Ok, tr!("linux.luks.ok"))
    } else {
        f(Severity::Warning, tr!("sys.disk_unencrypted.title"))
            .detail(tr!("sys.disk_unencrypted.detail"))
            .advice(tr!("linux.luks.a1"))
            .advice(tr!("linux.luks.a2"))
    })
}

fn secure_boot() -> Option<Finding> {
    if !Path::new("/sys/firmware/efi").exists() {
        return Some(f(Severity::Info, tr!("linux.bios.title")).detail(tr!("linux.bios.detail")));
    }
    let dir = std::fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    let path = dir.flatten().map(|e| e.path()).find(|p| {
        p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("SecureBoot-8be4df61"))
    })?;
    let bytes = std::fs::read(path).ok()?;
    Some(if bytes.get(4) == Some(&1) {
        f(Severity::Ok, tr!("sys.secureboot.ok"))
    } else {
        f(Severity::Info, tr!("sys.secureboot.off"))
            .detail(tr!("linux.secureboot.detail"))
            .advice(tr!("linux.secureboot.a1"))
    })
}

fn ssh() -> Option<Finding> {
    let active = ["ssh", "sshd"]
        .iter()
        .any(|s| run("systemctl", &["is-active", s]).is_some_and(|o| o.trim() == "active"));
    if !active {
        return None;
    }
    // Configurazione effettiva: file principale + drop-in.
    let mut conf = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    if let Ok(dir) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        for e in dir.flatten() {
            conf.push('\n');
            conf.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
    let value = |key: &str| {
        conf.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .find(|l| l.to_lowercase().starts_with(&key.to_lowercase()))
            .and_then(|l| l.split_whitespace().nth(1))
            .map(str::to_lowercase)
    };
    let root = value("PermitRootLogin").as_deref() == Some("yes");
    let pwd = value("PasswordAuthentication").as_deref() != Some("no");
    if !root && !pwd {
        return Some(f(Severity::Ok, tr!("linux.ssh.ok")));
    }
    let mut finding = f(Severity::Warning, tr!("linux.ssh.title"));
    if root {
        finding = finding.advice(tr!("linux.ssh.root"));
    }
    if pwd {
        finding = finding.advice(tr!("linux.ssh.password"));
    }
    Some(finding.advice(tr!("linux.ssh.disable")))
}

/// `sudo` senza password per tutti i comandi: qualsiasi programma avviato dall'utente diventa
/// amministratore senza chiedere nulla. `sudo -n -l` non chiede la password: se serve, fallisce.
fn sudo_nopasswd() -> Option<Finding> {
    if !has("sudo") {
        return None;
    }
    let out = run("sudo", &["-n", "-l"])?;
    sudo_all_nopasswd(&out).then(|| f(Severity::Warning, tr!("linux.sudo.title")).detail(tr!("linux.sudo.detail")).advice(tr!("linux.sudo.a1")))
}

/// Una regola "(ALL…) NOPASSWD: ALL" nell'elenco di `sudo -l`.
pub(crate) fn sudo_all_nopasswd(out: &str) -> bool {
    out.lines().any(|l| {
        let l = l.trim();
        l.contains("NOPASSWD:") && l.split("NOPASSWD:").nth(1).is_some_and(|r| r.trim() == "ALL")
    })
}

/// Cartelle del PATH scrivibili da tutti o relative ("." o vuote): un programma malevolo può
/// mettervi un comando con lo stesso nome di uno di sistema.
fn writable_path() -> Option<Finding> {
    let path = std::env::var("PATH").ok()?;
    let bad = unsafe_path_entries(&path, |d| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(d).map(|m| {
            let mode = m.permissions().mode();
            // Scrivibile da tutti e senza "sticky bit" (come /tmp).
            mode & 0o002 != 0 && mode & 0o1000 == 0
        }).unwrap_or(false)
    });
    Some(if bad.is_empty() {
        f(Severity::Ok, tr!("linux.path.ok"))
    } else {
        f(Severity::Warning, tr!("linux.path.title")).detail(format!("{}\n\n{}", bad.iter().map(|b| format!("• {b}")).collect::<Vec<_>>().join("\n"), tr!("linux.path.detail"))).advice(tr!("linux.path.a1"))
    })
}

pub(crate) fn unsafe_path_entries(path: &str, world_writable: impl Fn(&str) -> bool) -> Vec<String> {
    let mut v = Vec::new();
    for d in path.split(':') {
        if d.is_empty() || d == "." || !d.starts_with('/') {
            v.push(if d.is_empty() { "(vuoto)".to_string() } else { d.to_string() });
        } else if world_writable(d) {
            v.push(d.to_string());
        }
    }
    v.dedup();
    v
}

/// Aggiornamenti del firmware (BIOS/UEFI, SSD, docking station…) tramite fwupd.
fn firmware() -> Option<Finding> {
    if !has("fwupdmgr") {
        return None;
    }
    let out = run("fwupdmgr", &["get-updates", "--json"])?;
    let updates = firmware_updates(&out)?;
    Some(if updates.is_empty() {
        f(Severity::Ok, tr!("linux.fw.ok"))
    } else {
        f(Severity::Warning, tr!(crate::i18n::plural("linux.fw.title", updates.len()), n = updates.len()))
            .detail(updates.iter().map(|u| format!("• {u}")).collect::<Vec<_>>().join("\n"))
            .advice(tr!("linux.fw.a1"))
            .advice(tr!("linux.fw.a2"))
    })
}

/// `fwupdmgr get-updates --json` → dispositivi con un aggiornamento ("Nome → versione").
/// `None` se la risposta non è leggibile.
pub(crate) fn firmware_updates(out: &str) -> Option<Vec<String>> {
    let start = out.find('{');
    let Some(start) = start else {
        // Senza dispositivi aggiornabili fwupdmgr risponde con un messaggio di testo.
        let l = out.to_lowercase();
        return (l.contains("no updat") || l.contains("no upgrades") || l.contains("no devices")).then(Vec::new);
    };
    let v: serde_json::Value = serde_json::from_str(&out[start..]).ok()?;
    Some(
        v["Devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| {
                let name = d["Name"].as_str()?;
                let ver = d["Releases"].as_array()?.first()?["Version"].as_str().unwrap_or("?");
                Some(format!("{name} → {ver}"))
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn sudo_e_path() {
        assert!(super::sudo_all_nopasswd("User marco may run the following commands:\n    (ALL) NOPASSWD: ALL\n"));
        assert!(!super::sudo_all_nopasswd("    (ALL : ALL) ALL\n    (root) NOPASSWD: /usr/bin/apt update\n"));
        let bad = super::unsafe_path_entries("/usr/bin::/opt/x:.:/usr/local/bin", |d| d == "/opt/x");
        assert_eq!(bad, vec!["(vuoto)".to_string(), "/opt/x".to_string(), ".".to_string()]);
    }

    #[test]
    fn firmware() {
        let j = r#"{"Devices":[{"Name":"System Firmware","Version":"1.10","Releases":[{"Version":"1.12"}]}]}"#;
        assert_eq!(super::firmware_updates(j), Some(vec!["System Firmware → 1.12".to_string()]));
        assert_eq!(super::firmware_updates(r#"{"Devices":[]}"#), Some(vec![]));
        assert_eq!(super::firmware_updates("No updatable devices"), Some(vec![]));
        assert_eq!(super::firmware_updates("Failed to connect to daemon"), None);
    }

    #[test]
    fn aggiornamenti_automatici_apt() {
        assert!(super::apt_unattended_on("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"));
        assert!(!super::apt_unattended_on("APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n"));
        assert!(!super::apt_unattended_on(""));
    }

    #[test]
    fn conteggi_flatpak_snap() {
        assert_eq!(super::count_flatpak("org.mozilla.firefox\norg.gnome.Platform\n"), 2);
        assert_eq!(super::count_flatpak("error: Unable to load summary from remote flathub: Could not resolve hostname\n"), 0);
        assert_eq!(super::count_snap("All snaps up to date.\n"), 0);
        assert_eq!(super::count_snap("Name     Version  Rev  Size  Publisher  Notes\nfirefox  147.0  7000  300MB  mozilla✓  -\n"), 1);
    }
}
