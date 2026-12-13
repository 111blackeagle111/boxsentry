//! Chi c'è sulla mia rete: elenco dei dispositivi collegati alla stessa rete del computer.
//!
//! * Per "svegliare" la tabella ARP si manda un pacchetto UDP vuoto a ogni indirizzo della
//!   rete di casa (/24), solo quando l'utente lo chiede (o con la scansione automatica, se ha
//!   attivato l'avviso dei nuovi dispositivi). Nessuna scansione delle porte.
//! * Nomi: chiesti al router (DNS inverso) e ai dispositivi stessi (mDNS, come fanno Apple e
//!   le stampanti di rete). Produttore: dal prefisso del MAC (database IEEE).
//! * I dispositivi già visti si salvano in `devices.json` per segnalare quelli nuovi.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub ip: String,
    pub mac: String,
    pub name: Option<String>,
    pub vendor: Option<String>,
    /// MAC "privato" (casuale): tipico di smartphone e tablet.
    pub random_mac: bool,
    pub is_me: bool,
    pub is_router: bool,
    /// Non era nell'elenco dei dispositivi conosciuti.
    pub new: bool,
}

// ---------------------------------------------------------------------------
// Tabella ARP
// ---------------------------------------------------------------------------

fn norm_mac(m: &str) -> Option<String> {
    let parts: Vec<String> = m.split([':', '-']).map(|p| format!("{:0>2}", p.to_lowercase())).collect();
    (parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok()) && parts.iter().any(|p| p != "00") && parts.iter().any(|p| p != "ff"))
        .then(|| parts.join(":"))
}

/// Coppie (IP, MAC) dalla tabella ARP, in qualsiasi formato: /proc/net/arp (Linux),
/// `arp -an` (macOS) o `arp -a` (Windows).
pub(crate) fn parse_arp(text: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split(|c: char| c.is_whitespace() || c == '(' || c == ')').filter(|w| !w.is_empty()).collect();
        let ip = words.iter().find(|w| w.parse::<Ipv4Addr>().is_ok());
        let mac = words.iter().find_map(|w| norm_mac(w));
        if let (Some(ip), Some(mac)) = (ip, mac) {
            let addr: Ipv4Addr = ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
            if !addr.is_multicast() && !addr.is_broadcast() && !ip.ends_with(".255") && !v.iter().any(|(i, _): &(String, String)| i == ip) {
                v.push((ip.to_string(), mac));
            }
        }
    }
    v
}

fn arp_table() -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        parse_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default())
    }
    #[cfg(target_os = "macos")]
    {
        parse_arp(&crate::util::run("arp", &["-an"]).unwrap_or_default())
    }
    #[cfg(windows)]
    {
        parse_arp(&crate::util::run("arp", &["-a"]).unwrap_or_default())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

/// Un pacchetto UDP vuoto verso ogni indirizzo della /24 fa sì che il sistema chieda il MAC di
/// ciascuno (ARP). Il contenuto non arriva a nessun servizio (porta 9, "discard").
fn wake_subnet(me: Ipv4Addr) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
    let [a, b, c, _] = me.octets();
    for d in 1..=254u8 {
        let ip = Ipv4Addr::new(a, b, c, d);
        if ip != me {
            let _ = sock.send_to(&[], SocketAddr::from((ip, 9)));
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    std::thread::sleep(Duration::from_millis(1500));
}

// ---------------------------------------------------------------------------
// Nomi: DNS inverso al router e mDNS
// ---------------------------------------------------------------------------

fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Richiesta DNS di tipo PTR. `qu`: risposta diretta (unicast) per mDNS.
pub(crate) fn ptr_query(id: u16, name: &str, qu: bool) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // ricorsione richiesta, 1 domanda
    if qu {
        q[2] = 0; // mDNS: nessun flag
    }
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(12u16.to_be_bytes()); // PTR
    q.extend(if qu { 0x8001u16 } else { 1 }.to_be_bytes());
    q
}

/// Legge un nome DNS (con i puntatori di compressione). Restituisce (nome, posizione dopo il nome).
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            end.get_or_insert(pos + 1);
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        labels.push(String::from_utf8_lossy(msg.get(pos + 1..pos + 1 + len)?).to_string());
        pos += 1 + len;
    }
    Some((labels.join("."), end?))
}

/// Risposte PTR di un messaggio DNS: (nome interrogato, nome trovato).
pub(crate) fn parse_ptr_answers(msg: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(h) = msg.get(..12) else { return out };
    let qd = u16::from_be_bytes([h[4], h[5]]) as usize;
    let an = u16::from_be_bytes([h[6], h[7]]) as usize + u16::from_be_bytes([h[10], h[11]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, p)) = read_name(msg, pos) else { return out };
        pos = p + 4;
    }
    for _ in 0..an.min(64) {
        let Some((owner, p)) = read_name(msg, pos) else { break };
        let Some(rr) = msg.get(p..p + 10) else { break };
        let typ = u16::from_be_bytes([rr[0], rr[1]]);
        let rdlen = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        if typ == 12
            && let Some((target, _)) = read_name(msg, p + 10)
        {
            out.push((owner.to_lowercase(), target.trim_end_matches(".local").trim_end_matches('.').to_string()));
        }
        pos = p + 10 + rdlen;
    }
    out
}

/// Nomi dei dispositivi: chiede al router (DNS inverso) e via mDNS.
fn names(ips: &[Ipv4Addr], router: Option<Ipv4Addr>) -> HashMap<String, String> {
    let mut found = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return found };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    for (i, ip) in ips.iter().enumerate() {
        let name = reverse_name(*ip);
        if let Some(r) = router {
            let _ = sock.send_to(&ptr_query(i as u16, &name, false), SocketAddr::from((r, 53)));
        }
        let _ = sock.send_to(&ptr_query(i as u16, &name, true), SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), 5353)));
    }
    let deadline = Instant::now() + Duration::from_millis(2000);
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        let Ok((n, _)) = sock.recv_from(&mut buf) else { continue };
        for (owner, target) in parse_ptr_answers(&buf[..n]) {
            if let Some(ip) = ips.iter().find(|ip| reverse_name(**ip) == owner)
                && !target.is_empty()
            {
                // Il nome del dispositivo (mDNS) è più parlante di quello del router: vince.
                found.insert(ip.to_string(), target);
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Dispositivi conosciuti
// ---------------------------------------------------------------------------

fn store_path() -> Option<std::path::PathBuf> {
    crate::config::data_dir().map(|d| d.join("devices.json"))
}

fn known() -> Option<Vec<String>> {
    let text = std::fs::read_to_string(store_path()?).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    Some(v["devices"].as_array()?.iter().filter_map(|d| d["mac"].as_str().map(String::from)).collect())
}

/// Salva i dispositivi come conosciuti (si aggiungono a quelli già salvati).
pub fn remember(devices: &[Device]) {
    let Some(p) = store_path() else { return };
    let mut list: Vec<Value> = std::fs::read_to_string(&p)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v["devices"].as_array().cloned())
        .unwrap_or_default();
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    for d in devices {
        if !list.iter().any(|x| x["mac"].as_str() == Some(&d.mac)) {
            list.push(json!({ "mac": d.mac, "name": d.name, "vendor": d.vendor, "first_seen": today }));
        }
    }
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(p, serde_json::to_string_pretty(&json!({ "devices": list })).unwrap_or_default());
}

pub fn forget_all() {
    if let Some(p) = store_path() {
        let _ = std::fs::remove_file(p);
    }
}

/// MAC "privato": secondo bit del primo byte a 1 (indirizzo amministrato localmente).
pub(crate) fn is_random_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0x02 != 0)
}

fn vendor(mac: &str) -> Option<String> {
    oui_data::lookup(mac).map(|o| o.organization().to_string())
}

/// Indirizzo locale e router (dalla scheda di rete in uso).
fn local_and_router() -> Option<(Ipv4Addr, Option<Ipv4Addr>)> {
    let info = super::netinfo::last();
    let me = info.as_ref().and_then(|i| i.local_v4.iter().find_map(|a| a.parse::<Ipv4Addr>().ok())).or_else(|| {
        let s = UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect("192.0.2.1:9").ok()?;
        match s.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
            _ => None,
        }
    })?;
    let router = info.and_then(|i| i.gateway).and_then(|g| g.parse().ok());
    Some((me, router))
}

/// Elenco dei dispositivi della rete. `None` se il computer non è collegato a una rete locale.
pub fn scan() -> Option<Vec<Device>> {
    let (me, router) = local_and_router()?;
    if !me.is_private() {
        return None;
    }
    wake_subnet(me);
    let [a, b, c, _] = me.octets();
    let table: Vec<(String, String)> = arp_table().into_iter().filter(|(ip, _)| ip.parse::<Ipv4Addr>().is_ok_and(|x| x.octets()[..3] == [a, b, c])).collect();
    let ips: Vec<Ipv4Addr> = table.iter().filter_map(|(ip, _)| ip.parse().ok()).collect();
    let names = names(&ips, router);
    let known = known();
    let mut list: Vec<Device> = table
        .into_iter()
        .map(|(ip, mac)| Device {
            name: names.get(&ip).cloned(),
            vendor: vendor(&mac),
            random_mac: is_random_mac(&mac),
            is_me: ip == me.to_string(),
            is_router: router.is_some_and(|r| r.to_string() == ip),
            new: known.as_ref().is_some_and(|k| !k.contains(&mac)),
            ip,
            mac,
        })
        .collect();
    // Il computer stesso non è nella sua tabella ARP.
    if !list.iter().any(|d| d.is_me) {
        list.push(Device { ip: me.to_string(), mac: String::new(), name: None, vendor: None, random_mac: false, is_me: true, is_router: false, new: false });
    }
    list.sort_by_key(|d| d.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0));
    // Prima scansione: tutti diventano conosciuti.
    if known.is_none() {
        remember(&list.iter().filter(|d| !d.mac.is_empty()).cloned().collect::<Vec<_>>());
    }
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabelle_arp() {
        let linux = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        wlp2s0\n192.168.1.40     0x1         0x0         00:00:00:00:00:00     *        wlp2s0\n";
        assert_eq!(parse_arp(linux), vec![("192.168.1.1".into(), "a4:2b:b0:11:22:33".into())]);
        let mac = "? (192.168.1.23) at 3a:4:b:1:2:3 on en0 ifscope [ethernet]\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
        assert_eq!(parse_arp(mac), vec![("192.168.1.23".into(), "3a:04:0b:01:02:03".into())]);
        let win = "Interfaccia: 192.168.1.10 --- 0xb\n  Indirizzo Internet     Indirizzo fisico      Tipo\n  192.168.1.1           a4-2b-b0-11-22-33     dinamico\n  192.168.1.255         ff-ff-ff-ff-ff-ff     statico\n";
        assert_eq!(parse_arp(win), vec![("192.168.1.1".into(), "a4:2b:b0:11:22:33".into())]);
        assert!(is_random_mac("3a:04:0b:01:02:03") && !is_random_mac("a4:2b:b0:11:22:33"));
    }

    #[test]
    fn dns_ptr() {
        let q = ptr_query(7, "1.1.168.192.in-addr.arpa", false);
        // Risposta: la domanda copiata + una risposta PTR con puntatore al nome della domanda.
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend([0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60]);
        let target: Vec<u8> = [&[6u8][..], b"router", &[4], b"casa", &[0]].concat();
        r.extend((target.len() as u16).to_be_bytes());
        r.extend(target);
        assert_eq!(parse_ptr_answers(&r), vec![("1.1.168.192.in-addr.arpa".to_string(), "router.casa".to_string())]);
    }
}
