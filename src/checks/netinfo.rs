//! "La tua connessione": IP locale e pubblico, gateway, DHCP, server DNS, operatore, IPv6 e CGNAT.
//! Le informazioni vengono raccolte durante il controllo della rete e mostrate in una scheda;
//! il controllo dei server DNS produce anche un risultato che conta nel punteggio.

use std::net::IpAddr;
use std::sync::Mutex;

use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

/// Dati della connessione mostrati nella scheda (l'ultimo controllo).
#[derive(Debug, Clone, Default)]
pub struct NetInfo {
    pub iface: Option<String>,
    pub local_v4: Vec<String>,
    pub local_v6: Vec<String>,
    /// `Some(true)` = indirizzo assegnato dal router (DHCP), `Some(false)` = impostato a mano.
    pub dhcp: Option<bool>,
    pub gateway: Option<String>,
    pub dns: Vec<DnsServer>,
    pub public_v4: Option<String>,
    pub public_v6: Option<String>,
    /// Operatore: "AS3269 · Telecom Italia".
    pub isp: Option<String>,
    pub rdns: Option<String>,
    pub ip_kind: IpKind,
    /// IP che il router dice di avere verso internet (via UPnP).
    pub router_wan: Option<String>,
    pub cgnat: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum IpKind {
    #[default]
    Unknown,
    /// Il nome inverso dell'IP fa pensare a un indirizzo fisso.
    ProbablyStatic,
    /// Il nome inverso fa pensare a un indirizzo che cambia.
    ProbablyDynamic,
    /// L'IP è cambiato rispetto a un controllo precedente.
    Changed,
    /// L'IP è lo stesso da almeno qualche giorno.
    SameSince(i64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsServer {
    pub ip: String,
    pub kind: DnsKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DnsKind {
    /// Il router o un altro dispositivo della rete di casa.
    Local,
    /// Un servizio sul computer stesso (systemd-resolved, dnsmasq…).
    Loopback,
    /// Un servizio DNS pubblico noto.
    Known(&'static str),
    /// Il DNS del proprio operatore.
    Isp(String),
    /// Un server sconosciuto: nome della rete a cui appartiene, se noto.
    Unknown(Option<String>),
    /// Non è stato possibile verificare a chi appartiene (servizio non raggiungibile).
    Unverified,
}

static LAST: Mutex<Option<NetInfo>> = Mutex::new(None);

/// Dati dell'ultimo controllo, per la scheda.
pub fn last() -> Option<NetInfo> {
    LAST.lock().ok().and_then(|g| g.clone())
}

pub(crate) fn store(info: NetInfo) {
    if let Ok(mut g) = LAST.lock() {
        *g = Some(info);
    }
}

// ---------------------------------------------------------------------------
// Servizi DNS pubblici noti
// ---------------------------------------------------------------------------

/// Indirizzi (o inizi di indirizzo) dei servizi DNS pubblici più usati.
const KNOWN_DNS: &[(&str, &[&str])] = &[
    ("Cloudflare", &["1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "2606:4700:4700::"]),
    ("Google", &["8.8.8.8", "8.8.4.4", "2001:4860:4860::"]),
    ("Quad9", &["9.9.9.9", "9.9.9.10", "9.9.9.11", "149.112.112.112", "149.112.112.10", "149.112.112.11", "2620:fe::"]),
    ("OpenDNS", &["208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123", "2620:119:35::", "2620:119:53::"]),
    ("AdGuard DNS", &["94.140.14.", "94.140.15.", "2a10:50c0::"]),
    ("NextDNS", &["45.90.28.", "45.90.30.", "2a07:a8c0:", "2a07:a8c1:"]),
    ("Mullvad DNS", &["194.242.2.", "2a07:e340::"]),
    ("CleanBrowsing", &["185.228.168.", "185.228.169.", "2a0d:2a00:"]),
    ("DNS4EU", &["86.54.11.", "2a13:1001::"]),
    ("Control D", &["76.76.2.", "76.76.10.", "2606:1a40:"]),
    ("dns0.eu", &["193.110.81.0", "185.253.5.0", "193.110.81.1", "185.253.5.1", "2a0f:fc80::", "2a0f:fc81::"]),
    ("Comodo Secure DNS", &["8.26.56.26", "8.20.247.20"]),
    ("Yandex DNS", &["77.88.8."]),
    ("DNS.WATCH", &["84.200.69.80", "84.200.70.40"]),
    ("UncensoredDNS", &["91.239.100.100", "89.233.43.71"]),
    ("Level 3", &["4.2.2."]),
];

pub(crate) fn known_dns(ip: &str) -> Option<&'static str> {
    let ip = ip.to_lowercase();
    KNOWN_DNS.iter().find(|(_, list)| list.iter().any(|p| if p.ends_with('.') || p.ends_with(':') { ip.starts_with(p) } else { ip == *p })).map(|(n, _)| *n)
}

/// Indirizzo della rete locale (privato, link-local o CGNAT).
pub(crate) fn is_local(ip: &str) -> bool {
    match ip.split('%').next().unwrap_or(ip).parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_private() || a.is_link_local() || in_cgnat_range(&a.to_string()),
        Ok(IpAddr::V6(a)) => {
            let s = a.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

pub(crate) fn is_loopback(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

/// 100.64.0.0/10: indirizzi usati dagli operatori per il CGNAT.
pub(crate) fn in_cgnat_range(ip: &str) -> bool {
    match ip.parse::<std::net::Ipv4Addr>() {
        Ok(a) => a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Operatore (Team Cymru, tramite DNS cifrato) e nome inverso
// ---------------------------------------------------------------------------

/// Risposte di una richiesta DNS cifrata (DoH). `None` se il servizio non risponde.
fn doh(name: &str, kind: &str) -> Option<Vec<String>> {
    for base in ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"] {
        let Ok(resp) = http().get(format!("{base}?name={name}&type={kind}")).header("Accept", "application/dns-json").send() else { continue };
        let Ok(v) = resp.json::<Value>() else { continue };
        if v["Status"].as_u64().is_some_and(|s| s == 0 || s == 3) {
            return Some(
                v["Answer"].as_array().into_iter().flatten().filter_map(|a| a["data"].as_str()).map(|s| s.trim_matches('"').replace("\" \"", "")).collect(),
            );
        }
    }
    None
}

/// Nome della zona per le ricerche inverse: 1.2.3.4 → "4.3.2.1".
fn reversed_v4(ip: &str) -> Option<String> {
    let a: std::net::Ipv4Addr = ip.parse().ok()?;
    let o = a.octets();
    Some(format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0]))
}

/// "3269 | 79.0.0.0/10 | IT | ripencc | 2004-06-09" → 3269
pub(crate) fn parse_cymru_origin(txt: &str) -> Option<u32> {
    txt.split('|').next()?.split_whitespace().next()?.parse().ok()
}

/// "3269 | IT | ripencc | 1997-11-24 | ASN-IBSNAZ, IT" → "ASN-IBSNAZ"
pub(crate) fn parse_cymru_name(txt: &str) -> Option<String> {
    let name = txt.split('|').nth(4)?.trim();
    let name = name.rsplit_once(", ").map(|(n, cc)| if cc.len() == 2 { n } else { name }).unwrap_or(name);
    (!name.is_empty()).then(|| name.to_string())
}

/// Numero e nome della rete (AS) a cui appartiene un IPv4.
fn asn_of(ip: &str) -> Option<(u32, Option<String>)> {
    let rev = reversed_v4(ip)?;
    let asn = doh(&format!("{rev}.origin.asn.cymru.com"), "TXT")?.iter().find_map(|t| parse_cymru_origin(t))?;
    let name = doh(&format!("AS{asn}.asn.cymru.com"), "TXT").and_then(|v| v.iter().find_map(|t| parse_cymru_name(t)));
    Some((asn, name))
}

fn rdns(ip: &str) -> Option<String> {
    let rev = reversed_v4(ip)?;
    doh(&format!("{rev}.in-addr.arpa"), "PTR")?.into_iter().next().map(|s| s.trim_end_matches('.').to_string())
}

/// Indizi nel nome inverso dell'IP pubblico.
pub(crate) fn guess_from_rdns(name: &str) -> IpKind {
    let n = name.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| n.contains(w));
    if has(&["static", "fixed", "statico", "business", "fisso"]) {
        IpKind::ProbablyStatic
    } else if has(&["dyn", "dhcp", "pool", "dsl", "ppp", "cable", "broadband", "dial", "client", "customer", "user", "fttx", "ftth", "adsl", "vdsl"]) {
        IpKind::ProbablyDynamic
    } else {
        IpKind::Unknown
    }
}

// ---------------------------------------------------------------------------
// Storico dell'IP pubblico (solo un'impronta, mai l'indirizzo in chiaro)
// ---------------------------------------------------------------------------

fn history_path() -> Option<std::path::PathBuf> {
    crate::config::data_dir().map(|d| d.join("ip-history.json"))
}

fn fingerprint(ip: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("boxsentry-ip:{ip}").as_bytes());
    h.iter().take(12).map(|b| format!("{b:02x}")).collect()
}

/// Confronta l'IP con quello visto nei controlli precedenti. Sul disco resta solo
/// un'impronta dell'indirizzo con la data, così l'IP non viene mai salvato.
fn ip_history(ip: &str) -> IpKind {
    let today = chrono::Local::now().date_naive();
    let Some(path) = history_path() else { return IpKind::Unknown };
    let prev: Value = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
    let fp = fingerprint(ip);
    let kind = history_kind(&prev, &fp, today);
    // Si aggiorna la data solo quando l'IP cambia, così "uguale da N giorni" resta vero.
    if prev["fp"].as_str() != Some(fp.as_str()) {
        let v = serde_json::json!({"fp": fp, "since": today.to_string()});
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&path, v.to_string());
    }
    kind
}

pub(crate) fn history_kind(prev: &Value, fp: &str, today: chrono::NaiveDate) -> IpKind {
    let Some(old) = prev["fp"].as_str() else { return IpKind::Unknown };
    if old != fp {
        return IpKind::Changed;
    }
    let since = prev["since"].as_str().and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
    match since.map(|s| (today - s).num_days()) {
        Some(d) if d >= 7 => IpKind::SameSince(d),
        _ => IpKind::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Raccolta dei dati locali
// ---------------------------------------------------------------------------

/// Percorso predefinito da /proc/net/route: (interfaccia, gateway).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_route(text: &str) -> Option<(String, String)> {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 2 && f[1] == "00000000" {
            let g = u32::from_str_radix(f[2], 16).ok()?;
            if g == 0 {
                continue;
            }
            // Il gateway è scritto in esadecimale con i byte al contrario.
            let ip = std::net::Ipv4Addr::from(g.to_le_bytes());
            return Some((f[0].to_string(), ip.to_string()));
        }
    }
    None
}

/// Indirizzi IP presenti in un testo (righe di resolvectl, resolv.conf, scutil…).
pub(crate) fn ips_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim_matches(|c| c == '[' || c == ']' || c == '"');
        let base = t.split('%').next().unwrap_or(t);
        if base.parse::<IpAddr>().is_ok() && !out.iter().any(|x| x == base) {
            out.push(base.to_string());
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn local_info(info: &mut NetInfo) {
    use crate::util::run;
    // Percorso predefinito: interfaccia e gateway.
    if let Some(v) = run("ip", &["-j", "route", "show", "default"]).and_then(|s| serde_json::from_str::<Value>(&s).ok())
        && let Some(r) = v.as_array().and_then(|a| a.first())
    {
        info.gateway = r["gateway"].as_str().map(String::from);
        info.iface = r["dev"].as_str().map(String::from);
    }
    if let Some(dev) = info.iface.clone()
        && let Some(v) = run("ip", &["-j", "addr", "show", "dev", &dev]).and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        {
            for a in v.as_array().into_iter().flatten().flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default()) {
                let ip = a["local"].as_str().unwrap_or_default().to_string();
                match a["family"].as_str() {
                    Some("inet") => {
                        // Il kernel segna come "dynamic" gli indirizzi ricevuti via DHCP.
                        info.dhcp = Some(a["dynamic"].as_bool().unwrap_or(false));
                        info.local_v4.push(ip);
                    }
                    Some("inet6") if a["scope"].as_str() == Some("global") => info.local_v6.push(ip),
                    _ => {}
                }
            }
        }
    }
    // Server DNS: con systemd-resolved il file resolv.conf punta a 127.0.0.53 e i server
    // veri si leggono con resolvectl.
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let mut servers: Vec<String> = conf.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).flat_map(ips_in).collect();
    if servers.iter().any(|s| s == "127.0.0.53")
        && let Some(out) = run("resolvectl", &["dns"])
    {
        let upstream: Vec<String> = out.lines().filter_map(|l| l.split_once(':').map(|x| x.1)).flat_map(ips_in).collect();
        if !upstream.is_empty() {
            servers = upstream;
        }
    }
    info.dns = servers.into_iter().map(|ip| DnsServer { ip, kind: DnsKind::Unknown(None) }).collect();
}

#[cfg(target_os = "macos")]
fn local_info(info: &mut NetInfo) {
    use crate::util::run;
    if let Some(r) = run("route", &["-n", "get", "default"]) {
        for l in r.lines() {
            if let Some(v) = l.trim().strip_prefix("gateway:") {
                info.gateway = Some(v.trim().to_string());
            } else if let Some(v) = l.trim().strip_prefix("interface:") {
                info.iface = Some(v.trim().to_string());
            }
        }
    }
    if let Some(dev) = info.iface.clone() {
        if let Some(ip) = run("ipconfig", &["getifaddr", &dev]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            info.local_v4.push(ip);
        }
        // "ipconfig getpacket" restituisce il pacchetto DHCP solo se l'indirizzo arriva dal router.
        info.dhcp = Some(run("ipconfig", &["getpacket", &dev]).is_some_and(|s| s.contains("yiaddr")));
        if let Some(ifc) = run("ifconfig", &[&dev]) {
            for l in ifc.lines() {
                if let Some(rest) = l.trim().strip_prefix("inet6 ") {
                    let ip = rest.split_whitespace().next().unwrap_or("").split('%').next().unwrap_or("");
                    if !ip.starts_with("fe80") && !ip.is_empty() && !info.local_v6.iter().any(|x| x == ip) {
                        info.local_v6.push(ip.to_string());
                    }
                }
            }
        }
    }
    // Server DNS del primo resolver di "scutil --dns".
    if let Some(s) = run("scutil", &["--dns"]) {
        let first = s.split("resolver #2").next().unwrap_or(&s);
        let servers: Vec<String> = first.lines().filter(|l| l.trim().starts_with("nameserver[")).filter_map(|l| l.split_once(':').map(|x| x.1)).flat_map(ips_in).collect();
        info.dns = servers.into_iter().map(|ip| DnsServer { ip, kind: DnsKind::Unknown(None) }).collect();
    }
}

#[cfg(windows)]
fn local_info(info: &mut NetInfo) {
    let script = r#"$c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1
if ($c) {
  [pscustomobject]@{
    iface = $c.InterfaceAlias
    ipv4 = @($c.IPv4Address | ForEach-Object { $_.IPAddress })
    ipv6 = @($c.IPv6Address | ForEach-Object { $_.IPAddress })
    gw = $c.IPv4DefaultGateway.NextHop
    dns = @($c.DNSServer | ForEach-Object { $_.ServerAddresses })
    dhcp = "$((Get-NetIPInterface -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4).Dhcp)"
  } | ConvertTo-Json -Compress
}"#;
    let Some(v) = crate::util::powershell(script).and_then(|s| serde_json::from_str::<Value>(s.trim()).ok()) else { return };
    let strings = |k: &str| -> Vec<String> {
        match &v[k] {
            Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            Value::String(s) => vec![s.clone()],
            _ => vec![],
        }
    };
    info.iface = v["iface"].as_str().map(String::from);
    info.local_v4 = strings("ipv4");
    info.local_v6 = strings("ipv6").into_iter().filter(|ip| !ip.to_lowercase().starts_with("fe80")).collect();
    info.gateway = v["gw"].as_str().map(String::from);
    info.dhcp = v["dhcp"].as_str().map(|s| s.eq_ignore_ascii_case("Enabled"));
    let mut seen = Vec::new();
    for ip in strings("dns") {
        if !seen.contains(&ip) {
            seen.push(ip.clone());
            info.dns.push(DnsServer { ip, kind: DnsKind::Unknown(None) });
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_info(_info: &mut NetInfo) {}

// ---------------------------------------------------------------------------
// Raccolta completa e risultati
// ---------------------------------------------------------------------------

/// Raccoglie i dati della connessione. `public_v4` e `router_wan` arrivano dagli altri
/// controlli della rete, per non ripetere le stesse richieste.
pub fn collect(public_v4: Option<String>, router_wan: Option<String>) -> (NetInfo, Vec<Finding>) {
    let mut info = NetInfo { public_v4: public_v4.clone(), router_wan: router_wan.clone(), ..Default::default() };
    local_info(&mut info);
    // Ripieghi se i comandi del sistema non ci sono.
    if info.local_v4.is_empty() {
        // "Collegare" un socket UDP non invia nulla: serve solo a sapere quale indirizzo
        // locale verrebbe usato per uscire su internet.
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect("192.0.2.1:9").is_ok()
            && let Ok(addr) = sock.local_addr()
            && !addr.ip().is_unspecified()
        {
            info.local_v4.push(addr.ip().to_string());
        }
    }
    #[cfg(target_os = "linux")]
    if info.gateway.is_none() {
        let (iface, gw) = std::fs::read_to_string("/proc/net/route").ok().and_then(|t| parse_proc_route(&t)).unzip();
        info.gateway = gw;
        if info.iface.is_none() {
            info.iface = iface;
        }
    }

    // IPv6 pubblico: risponde solo se la connessione ha IPv6.
    info.public_v6 = http()
        .get("https://api6.ipify.org")
        .send()
        .and_then(|r| r.text())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.parse::<std::net::Ipv6Addr>().is_ok());

    let my_asn = public_v4.as_deref().and_then(asn_of);
    if let Some((asn, name)) = &my_asn {
        info.isp = Some(match name {
            Some(n) => format!("AS{asn} · {n}"),
            None => format!("AS{asn}"),
        });
    }
    if let Some(ip) = &public_v4 {
        info.rdns = rdns(ip);
        let from_history = ip_history(ip);
        info.ip_kind = match (from_history, info.rdns.as_deref().map(guess_from_rdns)) {
            (IpKind::Changed, _) => IpKind::Changed,
            (_, Some(k @ (IpKind::ProbablyStatic | IpKind::ProbablyDynamic))) => k,
            (h, _) => h,
        };
    }

    // CGNAT: l'IP che il router ha verso internet è diverso da quello che vede internet,
    // oppure è nell'intervallo riservato agli operatori.
    info.cgnat = match (&router_wan, &public_v4) {
        // Se il router ha un IP diverso da quello visto da internet, c'è un'altra rete di
        // mezzo: CGNAT dell'operatore o un secondo router.
        (Some(wan), Some(public)) => Some(wan != public),
        (Some(wan), None) => Some(in_cgnat_range(wan) || is_local(wan)),
        _ => None,
    };

    // Classificazione dei server DNS.
    let gateway = info.gateway.clone();
    for d in info.dns.iter_mut() {
        d.kind = if is_loopback(&d.ip) {
            DnsKind::Loopback
        } else if is_local(&d.ip) || gateway.as_deref() == Some(d.ip.as_str()) {
            DnsKind::Local
        } else if let Some(n) = known_dns(&d.ip) {
            DnsKind::Known(n)
        } else {
            // Si segnala come sconosciuto solo ciò che si è potuto verificare davvero:
            // se l'operatore del proprio IP o del server non si riesce a sapere, niente avvisi.
            match (asn_of(&d.ip), &my_asn) {
                (Some((asn, name)), Some((mine, _))) if *mine == asn => DnsKind::Isp(name.unwrap_or_else(|| format!("AS{asn}"))),
                (Some((asn, name)), Some(_)) => DnsKind::Unknown(Some(name.map(|n| format!("AS{asn} · {n}")).unwrap_or_else(|| format!("AS{asn}")))),
                _ => DnsKind::Unverified,
            }
        };
    }

    let mut out = Vec::new();
    out.extend(dns_finding(&info.dns));
    out.extend(dns_integrity());
    if info.cgnat == Some(true) {
        out.push(
            Finding::new(Category::Network, Severity::Info, tr!("netinfo.cgnat.title"))
                .detail(tr!("netinfo.cgnat.detail", wan = router_wan.unwrap_or_default(), public = public_v4.unwrap_or_else(|| "?".into())))
                .advice(tr!("netinfo.cgnat.a1"))
                .advice(tr!("netinfo.cgnat.a2")),
        );
    }
    (info, out)
}

/// Nomi con indirizzi fissi e noti: se il DNS in uso risponde altro, qualcuno (di solito un
/// router compromesso) sta falsificando le risposte.
const FIXED_NAMES: &[(&str, &[&str])] = &[
    ("one.one.one.one", &["1.1.1.1", "1.0.0.1"]),
    ("dns.google", &["8.8.8.8", "8.8.4.4"]),
    ("dns.quad9.net", &["9.9.9.9", "149.112.112.112"]),
];

fn resolve_v4(name: &str) -> Option<Vec<String>> {
    use std::net::ToSocketAddrs;
    let addrs = (name, 0u16).to_socket_addrs().ok()?;
    Some(addrs.filter(|a| a.is_ipv4()).map(|a| a.ip().to_string()).collect())
}

/// Valutazione: `answers` = risposte del DNS di sistema per FIXED_NAMES (None = nessuna
/// risposta), `nx` = indirizzi restituiti per un nome inesistente.
pub(crate) fn dns_integrity_verdict(answers: &[Option<Vec<String>>], nx: &[String]) -> Option<Finding> {
    let checked: Vec<(&str, &Vec<String>)> = FIXED_NAMES.iter().zip(answers).filter_map(|((n, _), a)| a.as_ref().filter(|a| !a.is_empty()).map(|a| (*n, a))).collect();
    let wrong: Vec<String> = FIXED_NAMES
        .iter()
        .zip(answers)
        .filter_map(|((n, exp), a)| a.as_ref().filter(|a| !a.is_empty() && !a.iter().any(|ip| exp.contains(&ip.as_str()))).map(|a| format!("{n} → {}", a.join(", "))))
        .collect();
    if !wrong.is_empty() && wrong.len() * 2 >= checked.len() {
        return Some(
            Finding::new(Category::Network, Severity::Critical, tr!("netinfo.hijack.title"))
                .detail(format!("{}\n\n{}", wrong.iter().map(|w| format!("• {w}")).collect::<Vec<_>>().join("\n"), tr!("netinfo.hijack.detail")))
                .advice(tr!("netinfo.hijack.a1"))
                .advice(tr!("netinfo.hijack.a2"))
                .advice(tr!("netinfo.hijack.a3")),
        );
    }
    if !nx.is_empty() {
        return Some(
            Finding::new(Category::Network, Severity::Info, tr!("netinfo.nx.title"))
                .detail(tr!("netinfo.nx.detail", ip = nx.join(", ")))
                .advice(tr!("netinfo.nx.a1")),
        );
    }
    (!checked.is_empty()).then(|| Finding::new(Category::Network, Severity::Ok, tr!("netinfo.hijack.ok")))
}

fn dns_integrity() -> Option<Finding> {
    let answers: Vec<Option<Vec<String>>> = FIXED_NAMES.iter().map(|(n, _)| resolve_v4(n)).collect();
    // Un nome che non esiste: deve dare errore, non un indirizzo.
    let mut rnd = [0u8; 6];
    let _ = getrandom::fill(&mut rnd);
    let nx = resolve_v4(&format!("boxsentry-{}.example.com", hex::encode(rnd))).unwrap_or_default();
    dns_integrity_verdict(&answers, &nx)
}

pub(crate) fn dns_label(d: &DnsServer) -> String {
    match &d.kind {
        DnsKind::Local => tr!("netinfo.dns.local"),
        DnsKind::Loopback => tr!("netinfo.dns.loopback"),
        DnsKind::Known(n) => (*n).to_string(),
        DnsKind::Isp(n) => tr!("netinfo.dns.isp", name = n),
        DnsKind::Unknown(Some(n)) => tr!("netinfo.dns.unknown_net", name = n),
        DnsKind::Unknown(None) => tr!("netinfo.dns.unknown"),
        DnsKind::Unverified => tr!("netinfo.dns.unverified"),
    }
}

/// Server DNS: un server sconosciuto può voler dire che qualcuno li ha cambiati
/// (malware o router manomesso) per dirottare le visite su siti falsi.
pub(crate) fn dns_finding(dns: &[DnsServer]) -> Option<Finding> {
    if dns.is_empty() {
        return None;
    }
    let list = dns.iter().map(|d| format!("• {} — {}", d.ip, dns_label(d))).collect::<Vec<_>>().join("\n");
    let unknown: Vec<&DnsServer> = dns.iter().filter(|d| matches!(d.kind, DnsKind::Unknown(_))).collect();
    // Se nessun server si è potuto verificare, non c'è niente da dire.
    if unknown.is_empty() && dns.iter().any(|d| d.kind == DnsKind::Unverified) && !dns.iter().any(|d| matches!(d.kind, DnsKind::Known(_) | DnsKind::Isp(_))) {
        return None;
    }
    Some(if unknown.is_empty() {
        Finding::new(Category::Network, Severity::Ok, tr!("netinfo.dns.ok")).detail(list)
    } else {
        Finding::new(Category::Network, Severity::Warning, tr!(crate::i18n::plural("netinfo.dns.sus.title", unknown.len()), n = unknown.len()))
            .detail(format!("{}\n{}", tr!("netinfo.dns.sus.detail"), list))
            .advice(tr!("netinfo.dns.sus.a1"))
            .advice(tr!("netinfo.dns.sus.a2"))
            .advice(tr!("netinfo.dns.sus.a3"))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn dns_falsificato() {
        let ok = |v: &[&str]| Some(v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(dns_integrity_verdict(&[ok(&["1.1.1.1", "1.0.0.1"]), ok(&["8.8.8.8"]), ok(&["9.9.9.9"])], &[]).unwrap().severity, Severity::Ok);
        assert_eq!(dns_integrity_verdict(&[ok(&["6.6.6.6"]), ok(&["6.6.6.6"]), ok(&["9.9.9.9"])], &[]).unwrap().severity, Severity::Critical);
        assert_eq!(dns_integrity_verdict(&[ok(&["1.1.1.1"]), ok(&["8.8.8.8"]), ok(&["9.9.9.9"])], &["92.242.132.24".into()]).unwrap().severity, Severity::Info);
        assert!(dns_integrity_verdict(&[None, None, None], &[]).is_none());
    }

    use super::*;

    #[test]
    fn classificazione_indirizzi() {
        assert_eq!(known_dns("1.1.1.1"), Some("Cloudflare"));
        assert_eq!(known_dns("2606:4700:4700::1111"), Some("Cloudflare"));
        assert_eq!(known_dns("94.140.14.14"), Some("AdGuard DNS"));
        assert_eq!(known_dns("1.1.1.10"), None);
        assert!(is_local("192.168.1.1"));
        assert!(is_local("fe80::1%3"));
        assert!(is_local("100.72.1.1"));
        assert!(!is_local("8.8.8.8"));
        assert!(is_loopback("127.0.0.53"));
        assert!(in_cgnat_range("100.64.0.1") && !in_cgnat_range("100.128.0.1"));
    }

    #[test]
    fn cymru_e_nome_inverso() {
        assert_eq!(parse_cymru_origin("3269 | 79.0.0.0/10 | IT | ripencc | 2004-06-09"), Some(3269));
        assert_eq!(parse_cymru_origin("13335 15169 | 1.1.1.0/24 | AU | apnic |"), Some(13335));
        assert_eq!(parse_cymru_name("3269 | IT | ripencc | 1997-11-24 | ASN-IBSNAZ, IT").as_deref(), Some("ASN-IBSNAZ"));
        assert_eq!(parse_cymru_name("13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US").as_deref(), Some("CLOUDFLARENET"));
        assert_eq!(reversed_v4("79.10.20.30").as_deref(), Some("30.20.10.79"));
        assert_eq!(guess_from_rdns("host30-20-dynamic.10-79-r.retail.telecomitalia.it"), IpKind::ProbablyDynamic);
        assert_eq!(guess_from_rdns("static-79-10-20-30.business.example.it"), IpKind::ProbablyStatic);
        assert_eq!(guess_from_rdns("mail.example.it"), IpKind::Unknown);
    }

    #[test]
    fn storico_ip() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 11).unwrap();
        let prev = serde_json::json!({"fp": "abc", "since": "2026-11-01"});
        assert_eq!(history_kind(&prev, "abc", today), IpKind::SameSince(40));
        assert_eq!(history_kind(&prev, "xyz", today), IpKind::Changed);
        assert_eq!(history_kind(&Value::Null, "abc", today), IpKind::Unknown);
        assert_ne!(fingerprint("1.2.3.4"), fingerprint("1.2.3.5"));
    }

    #[test]
    fn tabella_route() {
        let t = "Iface\tDestination\tGateway \tFlags\nwlp2s0\t00000000\t0101A8C0\t0003\nwlp2s0\t0001A8C0\t00000000\t0001\n";
        assert_eq!(parse_proc_route(t), Some(("wlp2s0".to_string(), "192.168.1.1".to_string())));
    }

    #[test]
    fn server_dns() {
        assert_eq!(ips_in("Global:\nLink 2 (wlp2s0): 192.168.1.1 fe80::1%2 2001:db8::53"), vec!["192.168.1.1", "fe80::1", "2001:db8::53"]);
        let ok = vec![DnsServer { ip: "192.168.1.1".into(), kind: DnsKind::Local }, DnsServer { ip: "1.1.1.1".into(), kind: DnsKind::Known("Cloudflare") }];
        assert_eq!(dns_finding(&ok).unwrap().severity, Severity::Ok);
        let bad = vec![DnsServer { ip: "185.1.2.3".into(), kind: DnsKind::Unknown(Some("AS9999 · STRANO".into())) }];
        assert_eq!(dns_finding(&bad).unwrap().severity, Severity::Warning);
        // Se non si è potuto verificare nulla, nessun avviso.
        let unverified = vec![DnsServer { ip: "203.0.113.53".into(), kind: DnsKind::Unverified }];
        assert!(dns_finding(&unverified).is_none());
    }
}
