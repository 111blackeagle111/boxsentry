<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <b>Deutsch</b></p>

**Sicherheits- und Datenschutz-Check für Windows, macOS und Linux**, mit grafischer Oberfläche in Rust ([egui](https://github.com/emilk/egui)).
Ein Projekt von [Marco's Box](https://www.marcosbox.com).

BoxSentry prüft Ihren Computer in sechs Bereichen: **System**, **Zugang & Daten**, **Browser**, **Privatsphäre**, **Netzwerk** und **Datenlecks & Identität**. Für jedes gefundene Problem erklärt es **Schritt für Schritt, wie Sie es beheben**, und ändert nie selbst etwas.

**Sprachen:** Italienisch, Englisch, Französisch, Deutsch und Spanisch. BoxSentry verwendet die Systemsprache; ist sie nicht dabei, wird Englisch verwendet. Die Sprache lässt sich in den Einstellungen ändern.

## Was geprüft wird

### System
| | Windows | macOS | Linux |
|---|---|---|---|
| Ausstehende Updates | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Systemsupport | Supportende von Windows 10 | Supportende der macOS-Version | Supportende der Distribution, Neustart erforderlich |
| Firewall | Firewall-Profile | Application Firewall | ufw / firewalld / nftables |
| Virenschutz | Sicherheitscenter (Defender oder andere) | – | – |
| Festplattenverschlüsselung | BitLocker / Geräteverschlüsselung | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| Systemschutz | UAC, SMBv1, Remotedesktop | SIP, Gatekeeper | SSH-Konfiguration |
| Im Netzwerk erreichbare Dienste (FTP, Telnet, RDP, VNC, Datenbanken…) | ✓ | ✓ | ✓ |

Alle Prüfungen funktionieren **ohne Administratorrechte**.

Außerdem:
- **Installierte Programme mit verfügbaren Updates** über [winget](https://github.com/microsoft/winget-cli) (Windows) und [Homebrew](https://brew.sh) (macOS).
- **Bekannte Sicherheitslücken, die ausstehende Updates schließen** (Debian, Ubuntu, Pop!_OS, Alpine), über [OSV.dev](https://osv.dev): Gemeldet werden nur Lücken, die das verfügbare Update tatsächlich behebt.
- **Autostart-Programme** (Run-Schlüssel und Autostart-Ordner, LaunchAgents, autostart, systemd-Benutzerdienste und crontab), mit Warnung bei verdächtigen Speicherorten.
- **Firmware-Updates** (BIOS/UEFI, SSDs, Docks …) mit [fwupd](https://fwupd.org) unter Linux.
- **Dienste, die andere Geräte im Netzwerk erreichen**, mit dem Namen des Dienstes, wenn bekannt, und **Docker-Container-Ports**, die für das ganze Netzwerk offen sind (auch solche, die ufw/firewalld umgehen).
- **hosts-Datei**, die wichtige Websites umleitet oder blockiert (Banken, Updates, Virenschutz), **System-Proxy** und PAC-Skripte, **hinzugefügte Stammzertifikate** (Linux und macOS, mit Warnung bei bekannt gefährlichen wie Superfish und bei Werkzeugen, die verschlüsselten Verkehr mitlesen).
- **Erweiterte Windows-Schutzfunktionen** (aus der Registry, ohne PowerShell): Speicherintegrität, LSA-Schutz, intelligente App-Steuerung, Blockieren potenziell unerwünschter Apps und überwachter Ordnerzugriff.
- **XProtect** (macOS): Warnung, wenn der integrierte Malware-Schutz seit über 60 Tagen nicht aktualisiert wurde.
- **Linux**: `sudo` ohne Passwort für alle Befehle und für jeden beschreibbare PATH-Ordner.
- **Linux:** automatische Sicherheitsupdates, AppArmor/SELinux und Schutz vor Prozessorlücken.
- **Bereits installierte Open-Source-Werkzeuge:** Mit [ClamAV](https://www.clamav.net) prüft BoxSentry, ob die Signaturen aktuell sind, und scannt den Download-Ordner; mit [Lynis](https://cisofy.com/lynis/) (Linux und macOS) zeigt es dessen Härtungsindex und Warnungen.

### Zugang & Daten
- **Bildschirmsperre**: an oder aus und nach wie vielen Minuten (GNOME, KDE, Cinnamon, MATE, Windows, macOS).
- **Automatische Anmeldung** ohne Passwort (GDM, SDDM, LightDM, Windows, macOS) und **Gastkonto** (macOS und LightDM).
- **Backups**: Dateiversionsverlauf und OneDrive (Windows), Time Machine (macOS), Déjà Dup, Pika Backup, Vorta, Back In Time, Kup, geplante restic/borg-Sicherungen (Linux), mit dem Datum des letzten Backups, wenn lesbar. Timeshift und Snapper werden als System-Snapshots erkannt, nicht als Backup Ihrer Dokumente.
- **Im Klartext gespeicherte Passwörter und Tokens** (Linux und macOS) in den Dateien von Git, AWS, GitHub CLI, Docker, npm, PyPI, FileZilla, `.netrc`, `.pgpass` und in `.env`-Dateien im Home-Ordner und auf dem Desktop. Die Werte werden nie angezeigt oder gesendet.
- **SSH-Schlüssel ohne Passphrase** (Linux und macOS) in `~/.ssh` (auch PuTTY).
- **Ungeschützte Browser-Passwörter** (Linux und macOS): Firefox, LibreWolf und Thunderbird ohne Hauptpasswort; Chrome, Edge, Brave und Vivaldi unter Linux ohne Schlüsselbund (fester Schlüssel). BoxSentry prüft nur den Schutz, **es liest oder entschlüsselt die Passwörter nie**.

Unter Windows entfallen die Prüfungen gespeicherter Passwörter, Tokens und Schlüssel: Genau diese Dateien liest Schadsoftware, die Daten stiehlt, und Virenscanner stellen jedes Programm unter Quarantäne, das das tut – auch wenn es sie nur prüfen will.

### Browser
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox und LibreWolf (unter Linux auch als Snap und Flatpak):
- installierte Version im Vergleich zur neuesten tatsächlich verteilten **stabilen** Version (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): Testversionen und erst vor wenigen Tagen erschienene Versionen werden nicht gemeldet;
- Version von **Thunderbird** (stabil oder ESR);
- deaktiviertes Safe Browsing / deaktivierter Phishing-Schutz;
- Nur-HTTPS-Modus (Firefox);
- Schutz vor Tracking: Drittanbieter-Cookies, sicheres DNS und ein Open-Source-Blocker für Werbung und Tracker (uBlock Origin, Privacy Badger…) sowie an den Browserhersteller gesendete Nutzungsstatistiken;
- Erweiterungen mit Zugriff auf alle Websites oder gefährlichen Berechtigungen.

BoxSentry liest nur Konfigurationsdateien: **Es greift niemals auf Cookies oder Verlauf zu**, und bei gespeicherten Passwörtern prüft es nur, ob sie geschützt sind, ohne sie zu lesen.

### Privatsphäre
- **An den Hersteller gesendete Daten**: Windows (Werbe-ID, optionale Diagnosedaten, personalisierte Benutzererfahrung, Online-Spracherkennung, Standort), macOS (Mac-Analyse, personalisierte Werbung, Siri-Verbesserung), Linux (popularity-contest, whoopsie, ubuntu-report, ABRT, KDE-Rückmeldung, GNOME-Ortungsdienste).
- **Kamera, Mikrofon und Standort**: Programme, die sie in den letzten 30 Tagen genutzt haben (Windows).
- **Bluetooth**, das für andere Geräte sichtbar ist oder ohne gekoppeltes Gerät eingeschaltet ist (Linux).
- **Flatpak-Apps**, die den ganzen Home-Ordner oder das System lesen können, mit Tipps, wie man sie mit Flatseal einschränkt.
- **Fotos mit GPS-Standort**: BoxSentry sucht die Koordinaten in den Fotos (JPEG, HEIC/HEIF, AVIF, PNG, WebP, TIFF, DNG) eines Ordners und entfernt sie auf Wunsch. Gelöscht wird nur der Standort: Das Bild wird nicht neu komprimiert, Größe und Datum der Datei bleiben gleich. Alles geschieht auf dem Computer.

### Netzwerk
- **Öffentliche IP** bei [Shodan InternetDB](https://internetdb.shodan.io): offene Ports, bekannte Schwachstellen (CVE) und Hinweise auf aus dem Internet sichtbare Kameras oder Videorekorder.
- **UPnP des Routers**: Liste automatisch geöffneter Ports, mit Warnung, wenn sie auf eine Kamera zeigen.
- **Kameras im lokalen Netzwerk** über ONVIF (WS-Discovery).
- **Aktuelles WLAN**: Warnung, wenn das Netz offen ist oder veralteten Schutz wie WEP oder WPA nutzt.
- **Ihre Verbindung**: lokale IP (vom Router vergeben oder manuell festgelegt), Router, öffentliche IPv4 und IPv6 (mit Hinweis, ob sie wahrscheinlich statisch oder dynamisch ist), Anbieter, Reverse-Name und ob CGNAT oder ein zweiter Router dazwischen liegt.
- **DNS-Server**: wer Ihre DNS-Anfragen beantwortet (Router, Anbieter oder bekannte Dienste wie Cloudflare und Quad9), mit Warnung bei unbekannten Servern, einem typischen Zeichen für von Schadsoftware oder einem manipulierten Router umgeleitetes DNS.
- **Geschwindigkeitstest** auf Wunsch (Download, Upload, Latenz und Jitter) mit den Testservern von Cloudflare: Er gehört nicht zur vollständigen Prüfung und zählt nicht zur Bewertung.

BoxSentry analysiert nur Ihre öffentliche IP und das Netzwerk, mit dem der Computer verbunden ist.
- **Manipuliertes DNS**: vergleicht die Antworten des verwendeten DNS für Namen mit festen Adressen (1.1.1.1, 8.8.8.8, 9.9.9.9), um einen kompromittierten Router zu erkennen; meldet auch Anbieter, die falsche Adressen auf Werbeseiten umleiten.
- **Geräte im Netzwerk**: wer verbunden ist (Name, Hersteller, IP, MAC), neue Geräte hervorgehoben. Kein Portscan: Die ARP-Tabelle wird gelesen, Namen werden beim Router und per mDNS erfragt.

### Datenlecks & Identität
- **E-Mail** → [XposedOrNot](https://xposedornot.com) und die öffentliche API von [LeakCheck](https://leakcheck.io): die Datenlecks, in denen sie vorkommt, und welche Daten offengelegt wurden.
- **Telefonnummer** → Kein kostenloser Dienst bietet die Suche nach Telefonnummern per API an. Mit einem **LeakCheck-Pro**-Schlüssel (optional, nur auf Ihrem Computer gespeichert) prüft BoxSentry die Nummer automatisch; ohne Schlüssel zeigt es, wie Sie Ihre Nummer schützen, und die kostenlose Prüfung im Browser.
- **Registro pubblico delle opposizioni**: für italienische Nummern, wie man sich gegen Werbeanrufe einträgt.
- **Passwort** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) mit *k-Anonymität*: Das Passwort wird auf Ihrem Computer in einen SHA-1-Hash umgewandelt, und an den Dienst werden **nur die ersten 5 Zeichen des Hashs** gesendet. Das Passwort verlässt nie Ihren Computer und wird nach der Prüfung aus dem Speicher gelöscht.
- **Passwortstärke**, berechnet auf Ihrem Computer mit [zxcvbn](https://github.com/dropbox/zxcvbn) (Bewertung und geschätzte Zeit zum Erraten).
- **Verdächtige E-Mail** → Fügen Sie den Absender einer erhaltenen Nachricht ein (samt Namen, z. B. `PayPal <hinweis@pay-pal.xyz>`), und BoxSentry sagt Ihnen, ob er wahrscheinlich gefälscht ist. Auf Ihrem Computer sucht es nach Nachahmungen von Banken, Post, Paketdiensten, Behörden und bekannten Diensten: vertauschte Zeichen (`paypa1.com`), Zeichen aus anderen Alphabeten, Tippfehler (`amazom.de`), eine Marke in einer inoffiziellen Domain (`dhl.de.sendung-pruefen.net`), ein Absendername, der nicht zur Adresse passt, kostenlose Postfächer, die sich als Firmen ausgeben, und bei Betrügern beliebte Endungen. Online prüft es mit kostenlosen Diensten ohne Schlüssel, ob die Domain existiert und E-Mails empfängt, ob sie SPF und DMARC hat (DNS-over-HTTPS von Cloudflare), seit wann sie registriert ist ([RDAP](https://rdap.org)), ob es ein Wegwerf-E-Mail-Dienst ist ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) und ob die Adresse bei [StopForumSpam](https://www.stopforumspam.com) gemeldet ist. Das Ergebnis zählt nicht zur Sicherheitsbewertung.
- **Ihre E-Mail-Domain** → SPF, DKIM (gängigste Selektoren), DMARC, MX und DNSSEC, um zu wissen, ob jemand im Namen Ihrer Domain E-Mails senden kann. Es werden nur öffentliche DNS-Einträge gelesen. Das Ergebnis zählt nicht zur Punktzahl.
- **Zwei-Schritt-Verifizierung**: Für Dienste aus einem Datenleck der Link zur Anleitung, von [2fa.directory](https://2fa.directory).

Die Prüfungen von E-Mail und Passwort nutzen kostenlose Dienste, die keinen API-Schlüssel benötigen.

### Sicherheitsbericht
Die Schaltfläche **Bericht exportieren** speichert einen HTML-Bericht mit Sicherheitswert (0–100), Prioritätenliste und der Lösung für jedes Problem. Er lässt sich in jedem Browser öffnen, drucken oder als PDF speichern. E-Mail-Adressen und Telefonnummern sind im Bericht teilweise ausgeblendet.

Im Terminal (auch auf einem Server per SSH): `boxsentry --cli` (Textbericht), `boxsentry --json` (Ergebnisse als JSON), `boxsentry --report bericht.html`, `boxsentry --help`. Exit-Code: 0 = keine Probleme, 1 = zu behebende Probleme, 2 = schwere Probleme.

### Werkzeuge
- **Link prüfen**, der per E-Mail, SMS oder WhatsApp kam, ohne ihn zu öffnen: Namen von Banken und Diensten auf inoffiziellen Seiten (PayPal, Amazon, Sparkasse-Imitate …), fast gleiche Namen, täuschende Zeichen, Zahlenadressen, Kurzlinks (man sieht das Ziel), Alter der Domain (RDAP) und öffentliche Phishing-Listen (OpenPhish, Phishing Army).
- **Heruntergeladene Datei prüfen** (auch per Drag & Drop ins Fenster): Nur der Fingerabdruck der Datei wird im Malware Hash Registry von Team Cymru und bei CIRCL hashlookup gesucht, mit Link zu VirusTotal. Die Datei verlässt nie den Computer.
- **Passwort- und Passphrase-Generator**, komplett lokal, mit Stärkeeinschätzung.

### Verlauf und automatische Prüfung
- **Verlauf**: Nach jeder vollständigen Prüfung vergleicht die Übersicht sie mit der vorherigen (Punktzahl, gelöste und neue Probleme) und zeigt ein Diagramm der letzten Punktzahlen. Der Verlauf (Datum, Punktzahl und Titel der Probleme) bleibt auf dem Computer und lässt sich in den Einstellungen löschen.
- **Automatische Prüfung** täglich oder wöchentlich, in den Einstellungen: BoxSentry prüft den Computer ohne Fenster und benachrichtigt nur bei neuen oder schweren Problemen. Es nutzt einen systemd-Timer des Benutzers (Linux), eine geplante Aufgabe (Windows) oder einen LaunchAgent (macOS), ohne Administratorrechte.
- **Problem ignorieren**, das Sie kennen und akzeptieren (Schaltfläche «Ignorieren»). Es zählt nicht mehr zur Punktzahl, im Bericht oder bei der automatischen Prüfung und bleibt unten in seinem Bereich, wo es sich wiederherstellen lässt.
- **Überwachung** bei der automatischen Prüfung: Benachrichtigung, wenn eine gewählte E-Mail in einem neuen Datenleck auftaucht oder sich ein neues Gerät mit dem Netzwerk verbindet.

### Updates, Design und Transparenz
- **Automatische Updates:** Beim Start prüft BoxSentry auf GitHub, ob es eine neue Version gibt, und installiert sie mit der Schaltfläche „Jetzt aktualisieren“ – unabhängig von der Installationsart (portabel, Installationsprogramm, macOS-App, AppImage, .deb/.rpm). Jede Datei wird anhand ihres veröffentlichten SHA-256-Fingerabdrucks geprüft; stimmt er nicht, wird das Update abgelehnt. Die Prüfung beim Start lässt sich in den Einstellungen ausschalten.
- **Helles, dunkles oder systemabhängiges Design**, über die Schaltfläche unten links oder in den Einstellungen. Standard ist das dunkle Design.
- **Hinweis beim ersten Start**, der erklärt, was auf dem Computer bleibt und was an welche Dienste gesendet wird. Er lässt sich unter „Über“ → „So funktioniert die Prüfung“ erneut lesen.

## Download

Laden Sie die neueste Version auf der Seite [Releases](https://github.com/marcogiannini/boxsentry/releases/latest) herunter. Für jedes System gibt es eine **portable** Version (startet ohne Installation und speichert ihre Einstellungen im eigenen Ordner) und eine **installierbare** Version.

| System | Portabel | Installierbar |
|---|---|---|
| Windows 10/11 (64 Bit) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel und Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows:** SmartScreen kann eine Warnung anzeigen, weil die Programmdatei nicht signiert ist: Klicken Sie auf „Weitere Informationen“ → „Trotzdem ausführen“. Das Installationsprogramm benötigt keine Administratorrechte (es installiert für den aktuellen Benutzer) und lässt sich über Einstellungen → Apps deinstallieren. Manche Virenscanner (zum Beispiel Bitdefender) können ein neues, unsigniertes Programm fälschlich melden: Sie können die Datei mit `SHA256SUMS.txt` prüfen und den Fehlalarm dem Hersteller des Virenscanners melden.

**macOS:** Die App ist nicht mit einem Apple-Zertifikat signiert. Klicken Sie beim ersten Start mit der rechten Maustaste auf BoxSentry → Öffnen, oder gehen Sie zu Systemeinstellungen → Datenschutz & Sicherheit → Trotzdem öffnen.

**Linux (AppImage):** Führen Sie `chmod +x BoxSentry-*.AppImage` aus und starten Sie die Datei per Doppelklick.

## Aus dem Quellcode kompilieren

Sie benötigen [Rust](https://rustup.rs) (eine aktuelle stabile Version).

```bash
# Linux: Abhängigkeiten für die grafische Oberfläche
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Ohne grafische Oberfläche:

```bash
cargo run --release -- --cli                    # Textbericht im Terminal
cargo run --release -- --report bericht.html    # HTML-Bericht
cargo run --release -- --json                   # Ergebnisse als JSON
```

## Eine neue Version veröffentlichen

Mit GitHub Actions läuft alles automatisch:

1. Ändern Sie `version` in `Cargo.toml` (z. B. `0.2.0`).
2. Optional: Beschreiben Sie die Neuerungen in `.github/release-notes/v0.2.0.md`.
3. Committen und pushen Sie auf `main`.

GitHub erstellt die portablen und installierbaren Versionen für Windows, macOS und Linux, legt den Tag `v0.2.0` an und veröffentlicht die Release mit allen Dateien. Die Pakete werden ohnehin bei jedem Push gebaut (herunterladbar im Tab Actions); eine Release wird nur erstellt, wenn sich die Version ändert.

## Übersetzungen

Die Texte stehen in den Dateien `locales/*.yml` (Format [rust-i18n](https://github.com/longbridge/rust-i18n)): Jeder Schlüssel enthält alle 5 Sprachen. Um eine Übersetzung zu korrigieren, bearbeiten Sie einfach die YAML-Datei; um eine Sprache hinzuzufügen, ergänzen Sie ihren Code bei jedem Schlüssel und in `src/i18n.rs`.

## Aufbau des Codes

```
src/
├── main.rs              Start der App und Modi --cli / --json / --report / --background-scan
├── app.rs               grafische Oberfläche (egui)
├── style.rs             Farben, Designs und Oberflächen-Komponenten
├── i18n.rs              Sprachauswahl
├── config.rs            gespeicherte Einstellungen (Sprache, Design, LeakCheck-Schlüssel, automatische Prüfung)
├── history.rs           Prüfverlauf
├── schedule.rs          automatische Prüfung (systemd, Aufgabenplanung, launchd) und Benachrichtigungen
├── report.rs            HTML- und Textbericht
├── model.rs             Ergebnisse (Finding), Schweregrad, Bereiche und Punktzahl
├── updater.rs           automatisches Update mit SHA-256-Prüfung
├── util.rs              Systembefehle, HTTP-Client, Versionsvergleich
└── checks/
    ├── system/          System: Windows, macOS, Linux, Supportende (eol.rs), offene Ports, Docker,
    │                    hosts, Proxy und Zertifikate (trust.rs)
    ├── software.rs      zu aktualisierende Programme (winget, Homebrew) und bekannte Schwachstellen (OSV.dev)
    ├── startup.rs       Autostart-Programme und geplante Aufgaben
    ├── tools.rs         ClamAV und Lynis
    ├── access.rs        Zugang & Daten: Bildschirmsperre, automatische Anmeldung, Backups, Klartext-Passwörter und -Schlüssel
    ├── mozpass.rs       Schutz der im Browser gespeicherten Passwörter
    ├── browser.rs       Browser: Versionen, Safe Browsing, Tracking, Erweiterungen
    ├── privacy.rs       Privatsphäre: Telemetrie, Bluetooth, Flatpak-Rechte
    ├── photos.rs        Fotos mit GPS-Standort (Suche und Entfernen)
    ├── network.rs       Netzwerk: Shodan InternetDB, UPnP, ONVIF-Kameras, WLAN
    ├── netinfo.rs       Verbindungsdaten und DNS-Server
    ├── speedtest.rs     Geschwindigkeitstest
    ├── leaks.rs         Datenlecks & Identität: E-Mail, Telefon und Passwort
    ├── sender.rs        verdächtige Absender
    ├── link.rs          Prüfung eines verdächtigen Links
    ├── filecheck.rs     Prüfung einer Datei über ihren Fingerabdruck
    ├── passgen.rs       Passwort- und Passphrase-Generator
    ├── lan.rs           Geräte im Netzwerk
    └── domain.rs        SPF, DKIM, DMARC einer Domain
locales/                 Übersetzungen (IT, EN, FR, DE, ES)
```

## Grenzen

BoxSentry prüft den **Sicherheitsstatus** des Computers: Es ist kein Virenschutz und ersetzt keinen professionellen Schwachstellenscanner. Einige Ergebnisse hängen von externen Diensten ab, die sich ändern oder vorübergehend nicht verfügbar sein können.

## Codesignatur

Die Windows-Versionen werden kostenlos von [SignPath.io](https://about.signpath.io) signiert, mit einem Zertifikat der [SignPath Foundation](https://signpath.org) (Antrag läuft: siehe [SIGNING.md](SIGNING.md)).

- Signiert werden nur Dateien, die GitHub Actions aus diesem Repository für veröffentlichte Releases erstellt.
- Autor und Freigabe der Signaturen: Marco Giannini ([@marcogiannini](https://github.com/marcogiannini)).
- Datenschutz: BoxSentry überträgt keine Daten außer den im Hinweis «So funktioniert die Prüfung» und in der [Datenschutzerklärung](PRIVACY.md) beschriebenen.

## Lizenz

BoxSentry ist freie Software unter der [MIT](LICENSE)-Lizenz © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
