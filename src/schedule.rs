//! Scansione automatica: BoxSentry viene avviato dal sistema con `--background-scan` ogni
//! giorno o ogni settimana, fa la scansione senza aprire la finestra, la salva nello storico
//! e manda una notifica se trova problemi nuovi o gravi.
//!
//! * Linux: timer systemd dell'utente (`~/.config/systemd/user/boxsentry-scan.timer`);
//! * Windows: operazione pianificata dell'utente "BoxSentry\Scansione automatica";
//! * macOS: LaunchAgent `~/Library/LaunchAgents/com.marcosbox.boxsentry.scan.plist`.
//!
//! Nessun permesso di amministratore: tutto gira con l'utente che ha attivato la funzione.

use std::path::PathBuf;

use crate::model::{Finding, Severity};
use crate::tr;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Freq {
    #[default]
    Off,
    Daily,
    Weekly,
}

impl Freq {
    pub fn as_str(self) -> &'static str {
        match self {
            Freq::Off => "off",
            Freq::Daily => "daily",
            Freq::Weekly => "weekly",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "daily" => Freq::Daily,
            "weekly" => Freq::Weekly,
            _ => Freq::Off,
        }
    }
}

pub const ARG: &str = "--background-scan";
#[allow(dead_code)]
const TASK_NAME: &str = r"BoxSentry\Scansione automatica";
#[allow(dead_code)]
const LABEL: &str = "com.marcosbox.boxsentry.scan";

/// Voce di avvio automatico creata da BoxSentry (da non segnalare tra i programmi all'avvio).
pub fn is_ours(name: &str, command: &str) -> bool {
    let n = name.to_lowercase();
    command.contains(ARG) || n.contains("boxsentry-scan") || n.contains(LABEL)
}

/// Programma da avviare: per l'AppImage il file .AppImage, non la cartella temporanea.
fn exe() -> Result<PathBuf, String> {
    if let Some(app) = std::env::var_os("APPIMAGE") {
        return Ok(PathBuf::from(app));
    }
    std::env::current_exe().map_err(|e| e.to_string())
}

/// File del timer systemd.
#[allow(dead_code)]
pub(crate) fn systemd_units(exe: &str, freq: Freq) -> (String, String) {
    let service = format!(
        "[Unit]\nDescription=BoxSentry: scansione automatica\n\n[Service]\nType=oneshot\nExecStart=\"{}\" {ARG}\nNice=10\n",
        exe.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let when = if freq == Freq::Daily { "daily" } else { "weekly" };
    let timer = format!(
        "[Unit]\nDescription=BoxSentry: scansione automatica\n\n[Timer]\nOnCalendar={when}\nRandomizedDelaySec=2h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
    );
    (service, timer)
}

/// Definizione dell'operazione pianificata di Windows (avvia anche le scansioni perse mentre il
/// computer era spento).
#[allow(dead_code)]
pub(crate) fn windows_task_xml(exe: &str, freq: Freq) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let schedule = if freq == Freq::Daily {
        "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".to_string()
    } else {
        "<ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><Monday /></DaysOfWeek></ScheduleByWeek>".to_string()
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>BoxSentry: scansione automatica di sicurezza e privacy</Description></RegistrationInfo>
  <Triggers><CalendarTrigger><StartBoundary>2026-01-05T12:00:00</StartBoundary><Enabled>true</Enabled>{schedule}</CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{}</Command><Arguments>{ARG}</Arguments></Exec></Actions>
</Task>
"#,
        esc(exe)
    )
}

/// LaunchAgent di macOS.
#[allow(dead_code)]
pub(crate) fn launchd_plist(exe: &str, freq: Freq) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let weekday = if freq == Freq::Weekly { "<key>Weekday</key><integer>1</integer>" } else { "" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{}</string><string>{ARG}</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>12</integer><key>Minute</key><integer>0</integer>{weekday}</dict>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
"#,
        esc(exe)
    )
}

#[cfg(target_os = "linux")]
pub fn apply(freq: Freq) -> Result<(), String> {
    use crate::util::run_status;
    let dir = dirs::config_dir().ok_or("config")?.join("systemd/user");
    let (svc, tmr) = (dir.join("boxsentry-scan.service"), dir.join("boxsentry-scan.timer"));
    if freq == Freq::Off {
        let _ = run_status("systemctl", &["--user", "disable", "--now", "boxsentry-scan.timer"]);
        let _ = std::fs::remove_file(&svc);
        let _ = std::fs::remove_file(&tmr);
        let _ = run_status("systemctl", &["--user", "daemon-reload"]);
        return Ok(());
    }
    let exe = exe()?;
    let (service, timer) = systemd_units(&exe.to_string_lossy(), freq);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(&svc, service).map_err(|e| e.to_string())?;
    std::fs::write(&tmr, timer).map_err(|e| e.to_string())?;
    let res = run_status("systemctl", &["--user", "daemon-reload"]).and_then(|_| run_status("systemctl", &["--user", "enable", "--now", "boxsentry-scan.timer"]));
    if res.is_err() {
        // Niente systemd per l'utente: non lasciamo file inutili.
        let _ = std::fs::remove_file(&svc);
        let _ = std::fs::remove_file(&tmr);
    }
    res
}

#[cfg(windows)]
pub fn apply(freq: Freq) -> Result<(), String> {
    use crate::util::run_status;
    if freq == Freq::Off {
        let _ = run_status("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]);
        return Ok(());
    }
    let exe = exe()?;
    let xml = windows_task_xml(&exe.to_string_lossy(), freq);
    // schtasks legge la definizione in UTF-16 con BOM.
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(|u| u.to_le_bytes()));
    let tmp = std::env::temp_dir().join("boxsentry-task.xml");
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    let res = run_status("schtasks", &["/Create", "/TN", TASK_NAME, "/XML", &tmp.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&tmp);
    res
}

#[cfg(target_os = "macos")]
pub fn apply(freq: Freq) -> Result<(), String> {
    use crate::util::run_status;
    let dir = dirs::home_dir().ok_or("home")?.join("Library/LaunchAgents");
    let plist = dir.join(format!("{LABEL}.plist"));
    let p = plist.to_string_lossy().to_string();
    if plist.exists() {
        let _ = run_status("launchctl", &["unload", "-w", &p]);
    }
    if freq == Freq::Off {
        let _ = std::fs::remove_file(&plist);
        return Ok(());
    }
    let exe = exe()?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(&plist, launchd_plist(&exe.to_string_lossy(), freq)).map_err(|e| e.to_string())?;
    run_status("launchctl", &["load", "-w", &p])
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn apply(_freq: Freq) -> Result<(), String> {
    Err("non supportato".into())
}

/// Scansione senza finestra: salva nello storico e manda una notifica se serve.
pub fn background_scan() {
    let config = crate::config::Config::load();
    let all = crate::checks::full_scan();
    let refs: Vec<&Finding> = all.iter().filter(|f| !config.is_ignored(f)).collect();
    let entry = crate::history::Entry::from_findings(&refs, true);
    let prev = crate::history::append(entry.clone());
    let new = prev.as_ref().map(|p| crate::history::diff(p, &entry).1).unwrap_or_else(|| entry.problems.clone());
    let crit = refs.iter().filter(|f| f.severity == Severity::Critical).count();
    // Email da tenere d'occhio e nuovi dispositivi sulla rete: notifiche separate.
    for email in &config.watch_emails {
        if let Some(fresh) = new_breaches(email) {
            notify(&tr!("watch.notify.email", email = email, list = fresh.join(", ")));
        }
    }
    if config.watch_devices
        && let Some(devices) = crate::checks::lan::scan()
    {
        let fresh: Vec<&crate::checks::lan::Device> = devices.iter().filter(|d| d.new).collect();
        if !fresh.is_empty() {
            let names: Vec<String> = fresh.iter().map(|d| d.name.clone().or(d.vendor.clone()).unwrap_or_else(|| d.ip.clone())).collect();
            notify(&tr!(crate::i18n::plural("watch.notify.devices", fresh.len()), n = fresh.len(), list = names.join(", ")));
            crate::checks::lan::remember(&devices);
        }
    }
    if new.is_empty() && crit == 0 {
        return; // nulla di nuovo: nessuna notifica
    }
    let body = if new.is_empty() {
        tr!("auto.notify.crit", score = entry.score, n = crit)
    } else {
        let mut b = tr!(crate::i18n::plural("auto.notify.new", new.len()), score = entry.score, n = new.len());
        for p in new.iter().take(3) {
            b.push_str(&format!("\n• {p}"));
        }
        b
    };
    notify(&body);
}

/// Furti di dati nuovi per un'email rispetto all'ultimo controllo (salvati in `watch.json`, solo
/// i nomi dei furti). `None` se non c'è nulla di nuovo o il servizio non risponde.
fn new_breaches(email: &str) -> Option<Vec<String>> {
    let names = crate::checks::leaks::breach_names(email)?;
    let path = crate::config::data_dir()?.join("watch.json");
    let mut v: serde_json::Value = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({}));
    let known: Option<Vec<String>> = v[email].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect());
    v[email] = serde_json::json!(names);
    let _ = std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap_or_default());
    // Primo controllo: si memorizza lo stato senza notificare quelli già noti.
    let fresh: Vec<String> = names.into_iter().filter(|n| known.as_ref().is_some_and(|k| !k.contains(n))).collect();
    (!fresh.is_empty()).then_some(fresh)
}

fn notify(body: &str) {
    #[cfg(target_os = "macos")]
    let _ = notify_rust::set_application("com.marcosbox.boxsentry");
    let _ = notify_rust::Notification::new().summary("BoxSentry").body(body).appname("BoxSentry").show();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn definizioni() {
        let (svc, tmr) = systemd_units("/home/marco/Applicazioni/BoxSentry.AppImage", Freq::Weekly);
        assert!(svc.contains("ExecStart=\"/home/marco/Applicazioni/BoxSentry.AppImage\" --background-scan"));
        assert!(tmr.contains("OnCalendar=weekly") && tmr.contains("Persistent=true"));
        let xml = windows_task_xml(r"C:\Program Files\BoxSentry\boxsentry.exe", Freq::Daily);
        assert!(xml.contains(r"<Command>C:\Program Files\BoxSentry\boxsentry.exe</Command>") && xml.contains("ScheduleByDay"));
        let pl = launchd_plist("/Applications/BoxSentry.app/Contents/MacOS/boxsentry", Freq::Weekly);
        assert!(pl.contains("<key>Weekday</key>"));
        assert!(is_ours("boxsentry-scan.service", ""));
        assert!(is_ours("Scansione automatica", r#""C:\x\boxsentry.exe" --background-scan"#));
        assert!(!is_ours("Dropbox", "dropbox"));
        assert_eq!(Freq::parse(Freq::Daily.as_str()), Freq::Daily);
    }
}
