<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <b>Français</b> · <a href="README.de.md">Deutsch</a></p>

**Contrôle de sécurité et de confidentialité pour Windows, macOS et Linux**, avec une interface graphique écrite en Rust ([egui](https://github.com/emilk/egui)).
Un projet de [Marco's Box](https://www.marcosbox.com).

BoxSentry vérifie votre ordinateur dans six domaines : **Système**, **Accès et données**, **Navigateurs**, **Vie privée**, **Réseau** et **Fuites et identité**. Pour chaque problème détecté, il explique **comment le corriger**, étape par étape, et ne modifie jamais rien tout seul.

**Langues :** italien, anglais, français, allemand et espagnol. BoxSentry utilise la langue du système ; si elle n'en fait pas partie, il utilise l'anglais. Vous pouvez changer de langue dans les Paramètres.

## Ce qu'il vérifie

### Système
| | Windows | macOS | Linux |
|---|---|---|---|
| Mises à jour en attente | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Support du système | fin de support de Windows 10 | fin de support de la version de macOS | fin de support de la distribution, redémarrage nécessaire |
| Pare-feu | profils du pare-feu | Application Firewall | ufw / firewalld / nftables |
| Antivirus | Centre de sécurité (Defender ou autres) | – | – |
| Chiffrement du disque | BitLocker / Chiffrement de l'appareil | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| Protections du système | UAC, SMBv1, Bureau à distance | SIP, Gatekeeper | configuration SSH |
| Services exposés sur le réseau (FTP, Telnet, RDP, VNC, bases de données…) | ✓ | ✓ | ✓ |

Toutes les vérifications fonctionnent **sans droits d'administrateur**.

En plus :
- **Programmes installés à mettre à jour** avec [winget](https://github.com/microsoft/winget-cli) (Windows) et [Homebrew](https://brew.sh) (macOS).
- **Vulnérabilités connues corrigées par les mises à jour en attente** (Debian, Ubuntu, Pop!_OS, Alpine) avec [OSV.dev](https://osv.dev) : seules les failles réellement corrigées par la mise à jour disponible sont signalées.
- **Programmes lancés au démarrage** (clés Run et dossier Démarrage, LaunchAgents, autostart, services systemd de l'utilisateur et crontab), avec un avertissement pour ceux placés à des endroits suspects.
- **Mises à jour du micrologiciel** (BIOS/UEFI, SSD, stations d'accueil…) avec [fwupd](https://fwupd.org) sous Linux.
- **Services accessibles par les autres appareils du réseau**, avec le nom du service quand il est connu, et **ports des conteneurs Docker** ouverts à tout le réseau (y compris ceux qui contournent ufw/firewalld).
- **Fichier hosts** qui redirige ou bloque des sites importants (banques, mises à jour, antivirus), **proxy système** et scripts PAC, **certificats racine ajoutés** (Linux et macOS, avec alerte pour ceux connus comme dangereux, par ex. Superfish, et pour les outils qui interceptent le trafic chiffré).
- **Protections avancées de Windows** (depuis le registre, sans PowerShell) : intégrité de la mémoire, protection LSA, Smart App Control, blocage des applications potentiellement indésirables et accès contrôlé aux dossiers.
- **XProtect** (macOS) : alerte si l'antimalware intégré n'a pas été mis à jour depuis plus de 60 jours.
- **Linux** : `sudo` sans mot de passe pour toutes les commandes et dossiers du PATH modifiables par tous.
- **Linux :** mises à jour de sécurité automatiques, AppArmor/SELinux et protections contre les failles du processeur.
- **Outils open source déjà installés :** avec [ClamAV](https://www.clamav.net), BoxSentry vérifie que les signatures sont à jour et analyse le dossier Téléchargements ; avec [Lynis](https://cisofy.com/lynis/) (Linux et macOS), il affiche son indice de durcissement et ses avertissements.

### Accès et données
- **Verrouillage de l'écran** : actif ou non et après combien de minutes (GNOME, KDE, Cinnamon, MATE, Windows, macOS).
- **Connexion automatique** sans mot de passe (GDM, SDDM, LightDM, Windows, macOS) et **compte invité** (macOS et LightDM).
- **Sauvegardes** : Historique des fichiers et OneDrive (Windows), Time Machine (macOS), Déjà Dup, Pika Backup, Vorta, Back In Time, Kup, restic/borg planifiés (Linux), avec la date de la dernière sauvegarde quand elle est lisible. Timeshift et Snapper sont reconnus comme des instantanés du système, pas comme des sauvegardes de vos documents.
- **Mots de passe et jetons enregistrés en clair** (Linux et macOS) dans les fichiers de Git, AWS, GitHub CLI, Docker, npm, PyPI, FileZilla, `.netrc`, `.pgpass` et dans les fichiers `.env` du dossier personnel et du bureau. Les valeurs ne sont jamais affichées ni envoyées.
- **Clés SSH sans phrase secrète** (Linux et macOS) dans `~/.ssh` (PuTTY aussi).
- **Mots de passe des navigateurs sans protection** (Linux et macOS) : Firefox, LibreWolf et Thunderbird sans mot de passe principal ; Chrome, Edge, Brave et Vivaldi sous Linux sans trousseau (clé fixe). BoxSentry vérifie seulement la protection, **il ne lit ni ne déchiffre les mots de passe**.

Sous Windows, les vérifications des mots de passe, jetons et clés enregistrés ne sont pas effectuées : lire ces fichiers est exactement ce que font les logiciels qui volent des données, et les antivirus mettent en quarantaine tout programme qui le fait, même pour simplement les vérifier.

### Navigateurs
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox et LibreWolf (y compris Snap et Flatpak sous Linux) :
- version installée comparée à la dernière version **stable** réellement distribuée (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf) : les versions de test et celles publiées depuis quelques jours ne sont pas signalées ;
- version de **Thunderbird** (stable ou ESR) ;
- navigation sécurisée / protection contre l'hameçonnage désactivée ;
- mode HTTPS uniquement (Firefox) ;
- protection contre le pistage : cookies tiers, DNS sécurisé et présence d'un bloqueur open source de publicités et de traqueurs (uBlock Origin, Privacy Badger…) et envoi de statistiques d'utilisation à l'éditeur du navigateur ;
- extensions ayant accès à tous les sites ou des autorisations dangereuses.

BoxSentry lit uniquement des fichiers de configuration : **il n'accède jamais aux cookies ni à l'historique**, et pour les mots de passe enregistrés il vérifie seulement leur protection, sans les lire.

### Vie privée
- **Données envoyées au fabricant** : Windows (identifiant de publicité, données de diagnostic facultatives, expériences personnalisées, reconnaissance vocale en ligne, position), macOS (analyses du Mac, publicités personnalisées, amélioration de Siri), Linux (popularity-contest, whoopsie, ubuntu-report, ABRT, retours KDE, services de localisation GNOME).
- **Caméra, micro et position** : les programmes qui les ont utilisés ces 30 derniers jours (Windows).
- **Bluetooth** visible par les autres appareils, ou activé sans appareil associé (Linux).
- **Applications Flatpak** qui peuvent lire tout le dossier personnel ou le système, avec des conseils pour les limiter avec Flatseal.
- **Photos avec position GPS** : BoxSentry cherche les coordonnées dans les photos (JPEG, HEIC/HEIF, AVIF, PNG, WebP, TIFF, DNG) d'un dossier et, si vous le demandez, les retire. Seule la position est effacée : l'image n'est pas recompressée et le fichier garde sa taille et sa date. Tout se passe sur l'ordinateur.

### Réseau
- **IP publique** sur [Shodan InternetDB](https://internetdb.shodan.io) : ports ouverts, vulnérabilités connues (CVE) et signes de caméras ou d'enregistreurs vidéo visibles depuis Internet.
- **UPnP du routeur** : liste des ports ouverts automatiquement, avec un avertissement s'ils pointent vers une caméra.
- **Caméras du réseau local** via ONVIF (WS-Discovery).
- **Wi-Fi utilisé** : avertissement si le réseau est ouvert ou utilise une protection dépassée comme WEP ou WPA.
- **Votre connexion** : IP locale (attribuée par la box ou définie manuellement), box, IP publique IPv4 et IPv6 (avec une indication si elle est probablement fixe ou dynamique), opérateur, nom inverse et présence d'un CGNAT ou d'une seconde box.
- **Serveurs DNS** : qui répond à vos requêtes DNS (box, opérateur ou services connus comme Cloudflare et Quad9), avec un avertissement pour les serveurs inconnus, signe typique d'un DNS détourné par un logiciel malveillant ou une box compromise.
- **Test de vitesse** à la demande (téléchargement, envoi, latence et gigue) avec les serveurs de test de Cloudflare : il ne fait pas partie de l'analyse complète et ne compte pas dans le score.

BoxSentry analyse uniquement votre IP publique et le réseau auquel l'ordinateur est connecté.
- **DNS falsifié** : compare les réponses du DNS utilisé pour des noms aux adresses fixes (1.1.1.1, 8.8.8.8, 9.9.9.9) afin de détecter un routeur compromis ; signale aussi les fournisseurs qui redirigent les adresses erronées vers des pages publicitaires.
- **Appareils sur le réseau** : qui est connecté (nom, fabricant, IP, MAC), avec les nouveaux appareils mis en évidence. Aucune analyse de ports : la table ARP est lue et les noms sont demandés au routeur et via mDNS.

### Fuites et identité
- **E-mail** → [XposedOrNot](https://xposedornot.com) et l'API publique de [LeakCheck](https://leakcheck.io) : les fuites de données où il apparaît et les données exposées.
- **Numéro de téléphone** → aucun service gratuit ne propose la recherche de numéros de téléphone via une API. Avec une clé **LeakCheck Pro** (facultative, enregistrée uniquement sur votre ordinateur), BoxSentry vérifie le numéro automatiquement ; sans clé, il indique comment protéger votre numéro et la vérification gratuite à faire dans le navigateur.
- **Registro pubblico delle opposizioni** : pour les numéros italiens, comment s'inscrire pour bloquer les appels commerciaux.
- **Mot de passe** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) avec *k-anonymat* : le mot de passe est transformé en empreinte SHA-1 sur votre ordinateur et **seuls les 5 premiers caractères de l'empreinte** sont envoyés au service. Le mot de passe ne quitte jamais votre ordinateur et est effacé de la mémoire après la vérification.
- **Robustesse du mot de passe** calculée sur votre ordinateur avec [zxcvbn](https://github.com/dropbox/zxcvbn) (score et temps estimé pour le deviner).
- **E-mail suspect** → collez l'expéditeur d'un message reçu (nom compris, ex. `PayPal <avis@pay-pal.xyz>`) et BoxSentry vous dit s'il est probablement faux. Sur votre ordinateur, il recherche les imitations de banques, de La Poste, de transporteurs, d'administrations et de services connus : lettres remplacées (`paypa1.com`), caractères d'autres alphabets, fautes de frappe (`amazom.fr`), marque dans un domaine non officiel (`laposte.fr.suivi-colis.net`), nom d'expéditeur qui ne correspond pas à l'adresse, boîtes gratuites se faisant passer pour des entreprises et extensions prisées des escrocs. En ligne, avec des services gratuits sans clé, il vérifie si le domaine existe et reçoit des e-mails, s'il a SPF et DMARC (DNS-over-HTTPS de Cloudflare), depuis quand il est enregistré ([RDAP](https://rdap.org)), s'il s'agit d'un service d'e-mails jetables ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) et si l'adresse est signalée par [StopForumSpam](https://www.stopforumspam.com). Le résultat ne compte pas dans le score de sécurité.
- **Votre domaine e-mail** → SPF, DKIM (sélecteurs les plus courants), DMARC, MX et DNSSEC, pour savoir si quelqu'un peut envoyer des e-mails en usurpant votre domaine. Seuls des enregistrements DNS publics sont lus. Le résultat ne compte pas dans le score.
- **Validation en deux étapes** : pour les services touchés par une fuite, le lien vers le guide pour l'activer, depuis [2fa.directory](https://2fa.directory).

Les vérifications de l'e-mail et du mot de passe utilisent des services gratuits qui ne demandent aucune clé API.

### Rapport de sécurité
Le bouton **Exporter le rapport** enregistre un rapport HTML avec un score de sécurité (0–100), la liste des priorités et la correction de chaque problème. Il s'ouvre dans n'importe quel navigateur et peut être imprimé ou enregistré en PDF. Dans le rapport, les e-mails et numéros de téléphone sont partiellement masqués.

Depuis le terminal (aussi sur un serveur via SSH) : `boxsentry --cli` (rapport texte), `boxsentry --json` (résultats en JSON), `boxsentry --report rapport.html`, `boxsentry --help`. Code de sortie : 0 = aucun problème, 1 = problèmes à corriger, 2 = problèmes graves.

### Outils
- **Vérifier un lien** reçu par e-mail, SMS ou WhatsApp, sans l'ouvrir : noms de banques et de services utilisés par des sites non officiels (PayPal, Amazon, Poste, Intesa, UniCredit…), noms presque identiques, caractères trompeurs, adresses numériques, liens raccourcis (on voit où ils mènent), âge du domaine (RDAP) et listes publiques d'hameçonnage (OpenPhish, Phishing Army).
- **Vérifier un fichier téléchargé** (aussi en le glissant sur la fenêtre) : seule l'empreinte du fichier est recherchée dans le Malware Hash Registry de Team Cymru et dans CIRCL hashlookup, avec un lien vers VirusTotal. Le fichier ne quitte jamais l'ordinateur.
- **Générateur de mots de passe et de phrases de passe**, entièrement local, avec une estimation de la robustesse.

### Historique et analyse automatique
- **Évolution** : après chaque contrôle complet, la Vue d'ensemble le compare au précédent (score, problèmes résolus et nouveaux) et affiche le graphique des derniers scores. L'historique (date, score et titres des problèmes) reste sur l'ordinateur et s'efface dans les Paramètres.
- **Analyse automatique** chaque jour ou chaque semaine, depuis les Paramètres : BoxSentry vérifie l'ordinateur sans ouvrir la fenêtre et envoie une notification seulement s'il trouve des problèmes nouveaux ou graves. Il utilise un minuteur systemd de l'utilisateur (Linux), une tâche planifiée (Windows) ou un LaunchAgent (macOS), sans droits d'administrateur.
- **Ignorer un problème** connu et accepté (bouton «Ignorer»). Il ne compte plus dans le score, le rapport ni l'analyse automatique, et reste en bas de sa section, d'où on peut le rétablir.
- **Surveillance** pendant l'analyse automatique : notification quand un e-mail choisi apparaît dans une nouvelle fuite ou quand un nouvel appareil se connecte au réseau.

### Mises à jour, thème et transparence
- **Mises à jour automatiques :** au démarrage, BoxSentry vérifie sur GitHub s'il existe une nouvelle version et l'installe avec le bouton « Mettre à jour », quel que soit le type d'installation (portable, installateur, app macOS, AppImage, .deb/.rpm). Chaque fichier est vérifié avec son empreinte SHA-256 publiée ; si elle ne correspond pas, la mise à jour est refusée. La vérification au démarrage peut être désactivée dans les Paramètres.
- **Thème clair, sombre ou comme le système**, avec le bouton en bas à gauche ou dans les Paramètres. Le thème sombre est celui par défaut.
- **Avertissement au premier lancement** qui explique ce qui reste sur l'ordinateur et ce qui est envoyé, et à quels services. Il peut être relu depuis « À propos » → « Fonctionnement de l'analyse ».

## Téléchargement

Téléchargez la dernière version depuis la page [Releases](https://github.com/marcogiannini/boxsentry/releases/latest). Pour chaque système, il existe une version **portable** (se lance sans rien installer et garde ses réglages dans son propre dossier) et une version **installable**.

| Système | Portable | Installable |
|---|---|---|
| Windows 10/11 (64 bits) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel et Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows :** SmartScreen peut afficher un avertissement car l'exécutable n'est pas signé : cliquez sur « Informations complémentaires » → « Exécuter quand même ». L'installateur ne demande pas de droits d'administrateur (il installe pour l'utilisateur actuel) et se désinstalle depuis Paramètres → Applications. Certains antivirus (Bitdefender, par exemple) peuvent signaler à tort un programme récent et non signé : vous pouvez vérifier le fichier avec `SHA256SUMS.txt` et signaler le faux positif à l'éditeur de l'antivirus.

**macOS :** l'app n'est pas signée avec un certificat Apple. Au premier lancement, faites un clic droit sur BoxSentry → Ouvrir, ou allez dans Réglages Système → Confidentialité et sécurité → Ouvrir quand même.

**Linux (AppImage) :** exécutez `chmod +x BoxSentry-*.AppImage`, puis lancez-le par un double-clic.

## Compiler depuis les sources

Il vous faut [Rust](https://rustup.rs) (une version stable récente).

```bash
# Linux : dépendances pour l'interface graphique
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Sans interface graphique :

```bash
cargo run --release -- --cli                    # rapport texte dans le terminal
cargo run --release -- --report rapport.html    # rapport HTML
cargo run --release -- --json                   # résultats en JSON
```

## Publier une nouvelle version

Tout est automatique avec GitHub Actions :

1. Mettez à jour `version` dans `Cargo.toml` (par ex. `0.2.0`).
2. Facultatif : décrivez les nouveautés dans `.github/release-notes/v0.2.0.md`.
3. Faites un commit et un push sur `main`.

GitHub compile les versions portables et installables pour Windows, macOS et Linux, crée le tag `v0.2.0` et publie la Release avec tous les fichiers. Les paquets sont compilés à chaque push de toute façon (téléchargeables depuis l'onglet Actions) ; une Release n'est créée que lorsque la version change.

## Traductions

Les textes se trouvent dans les fichiers `locales/*.yml` (format [rust-i18n](https://github.com/longbridge/rust-i18n)) : chaque clé contient les 5 langues. Pour corriger une traduction, il suffit de modifier le fichier YAML ; pour ajouter une langue, ajoutez son code à chaque clé et dans `src/i18n.rs`.

## Structure du code

```
src/
├── main.rs              démarrage de l'app et modes --cli / --json / --report / --background-scan
├── app.rs               interface graphique (egui)
├── style.rs             couleurs, thèmes et composants graphiques
├── i18n.rs              choix de la langue
├── config.rs            réglages enregistrés (langue, thème, clé LeakCheck, analyse automatique)
├── history.rs           historique des analyses
├── schedule.rs          analyse automatique (systemd, Planificateur de tâches, launchd) et notifications
├── report.rs            rapport HTML et texte
├── model.rs             résultats (Finding), gravité, domaines et score
├── updater.rs           mise à jour automatique vérifiée par SHA-256
├── util.rs              commandes système, client HTTP, comparaison de versions
└── checks/
    ├── system/          Système : Windows, macOS, Linux, fin de support (eol.rs), ports à l'écoute, Docker,
    │                    hosts, proxy et certificats (trust.rs)
    ├── software.rs      programmes à mettre à jour (winget, Homebrew) et vulnérabilités connues (OSV.dev)
    ├── startup.rs       programmes au démarrage et tâches planifiées
    ├── tools.rs         ClamAV et Lynis
    ├── access.rs        Accès et données : verrouillage, connexion automatique, sauvegardes, mots de passe et clés en clair
    ├── mozpass.rs       protection des mots de passe des navigateurs
    ├── browser.rs       Navigateurs : versions, navigation sécurisée, pistage, extensions
    ├── privacy.rs       Vie privée : télémétrie, Bluetooth, permissions Flatpak
    ├── photos.rs        photos avec position GPS (recherche et retrait)
    ├── network.rs       Réseau : Shodan InternetDB, UPnP, caméras ONVIF, Wi-Fi
    ├── netinfo.rs       données de connexion et serveurs DNS
    ├── speedtest.rs     test de vitesse
    ├── leaks.rs         Fuites et identité : e-mail, téléphone et mot de passe
    ├── sender.rs        expéditeurs suspects
    ├── link.rs          vérification d'un lien suspect
    ├── filecheck.rs     vérification d'un fichier par son empreinte
    ├── passgen.rs       générateur de mots de passe et de phrases de passe
    ├── lan.rs           appareils sur le réseau
    └── domain.rs        SPF, DKIM, DMARC d'un domaine
locales/                 traductions (IT, EN, FR, DE, ES)
```

## Limites

BoxSentry vérifie le **niveau de sécurité** de l'ordinateur : ce n'est pas un antivirus et il ne remplace pas un scanner de vulnérabilités professionnel. Certains résultats dépendent de services externes qui peuvent changer ou être temporairement indisponibles.

## Signature du code

Les versions Windows seront signées gratuitement par [SignPath.io](https://about.signpath.io), avec un certificat de [SignPath Foundation](https://signpath.org) (demande en cours : voir [SIGNING.md](SIGNING.md)).

- Seuls les fichiers compilés par GitHub Actions à partir de ce dépôt, pour les versions publiées, sont signés.
- Auteur et approbateur des signatures : Marco Giannini ([@marcogiannini](https://github.com/marcogiannini)).
- Confidentialité : BoxSentry ne transfère aucune donnée en dehors de ce qui est décrit dans l'avis «Comment fonctionne l'analyse» et dans la [politique de confidentialité](PRIVACY.md).

## Licence

BoxSentry est un logiciel libre publié sous licence [MIT](LICENSE) © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
