<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <a href="README.en.md">English</a> · <b>Español</b> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a></p>

**Control de seguridad y privacidad para Windows, macOS y Linux**, con interfaz gráfica escrita en Rust ([egui](https://github.com/emilk/egui)).
Un proyecto de [Marco's Box](https://www.marcosbox.com).

BoxSentry revisa tu equipo en seis áreas: **Sistema**, **Acceso y datos**, **Navegadores**, **Privacidad**, **Red** y **Filtraciones e identidad**. Para cada problema que encuentra explica **cómo solucionarlo**, paso a paso, y nunca cambia nada por su cuenta.

**Idiomas:** italiano, inglés, francés, alemán y español. BoxSentry usa el idioma del sistema; si no es uno de estos, usa el inglés. Puedes cambiar el idioma en Ajustes.

## Qué revisa

### Sistema
| | Windows | macOS | Linux |
|---|---|---|---|
| Actualizaciones pendientes | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Soporte del sistema | fin de soporte de Windows 10 | fin de soporte de la versión de macOS | fin de soporte de la distribución, reinicio necesario |
| Cortafuegos | perfiles del firewall | Application Firewall | ufw / firewalld / nftables |
| Antivirus | Centro de seguridad (Defender u otros) | – | – |
| Cifrado del disco | BitLocker / Cifrado de dispositivo | FileVault | LUKS |
| Arranque seguro (Secure Boot) | ✓ | – | ✓ |
| Protecciones del sistema | UAC, SMBv1, Escritorio remoto | SIP, Gatekeeper | configuración de SSH |
| Servicios expuestos en la red (FTP, Telnet, RDP, VNC, bases de datos…) | ✓ | ✓ | ✓ |

Todas las comprobaciones funcionan **sin permisos de administrador**.

Además:
- **Programas instalados por actualizar** con [winget](https://github.com/microsoft/winget-cli) (Windows) y [Homebrew](https://brew.sh) (macOS).
- **Vulnerabilidades conocidas que corrigen las actualizaciones pendientes** (Debian, Ubuntu, Pop!_OS, Alpine) con [OSV.dev](https://osv.dev): solo se señalan los fallos que la actualización disponible corrige de verdad.
- **Programas que se inician solos** (claves Run y carpeta Inicio, LaunchAgents, autostart, servicios systemd del usuario y crontab), con aviso para los que están en ubicaciones sospechosas.
- **Actualizaciones de firmware** (BIOS/UEFI, SSD, bases…) con [fwupd](https://fwupd.org) en Linux.
- **Servicios accesibles desde otros dispositivos de la red**, con el nombre del servicio cuando se conoce, y **puertos de contenedores Docker** abiertos a toda la red (también los que saltan ufw/firewalld).
- **Archivo hosts** que desvía o bloquea sitios importantes (bancos, actualizaciones, antivirus), **proxy del sistema** y scripts PAC, **certificados raíz añadidos** (Linux y macOS, con aviso para los conocidos como peligrosos, por ejemplo Superfish, y para las herramientas que interceptan el tráfico cifrado).
- **Protecciones avanzadas de Windows** (desde el registro, sin PowerShell): integridad de memoria, protección LSA, control inteligente de aplicaciones, bloqueo de aplicaciones potencialmente no deseadas y acceso controlado a carpetas.
- **XProtect** (macOS): aviso si el antimalware integrado lleva más de 60 días sin actualizarse.
- **Linux**: `sudo` sin contraseña para todos los comandos y carpetas del PATH en las que cualquiera puede escribir.
- **Linux:** actualizaciones de seguridad automáticas, AppArmor/SELinux y defensas contra los fallos del procesador.
- **Herramientas de código abierto ya instaladas:** con [ClamAV](https://www.clamav.net), BoxSentry comprueba que las firmas estén al día y analiza la carpeta Descargas; con [Lynis](https://cisofy.com/lynis/) (Linux y macOS), muestra su índice de robustez y sus avisos.

### Acceso y datos
- **Bloqueo de pantalla**: activo o no y tras cuántos minutos (GNOME, KDE, Cinnamon, MATE, Windows, macOS).
- **Inicio de sesión automático** sin contraseña (GDM, SDDM, LightDM, Windows, macOS) y **cuenta de invitado** (macOS y LightDM).
- **Copias de seguridad**: Historial de archivos y OneDrive (Windows), Time Machine (macOS), Déjà Dup, Pika Backup, Vorta, Back In Time, Kup, restic/borg programados (Linux), con la fecha de la última copia cuando se puede leer. Timeshift y Snapper se reconocen como instantáneas del sistema, no como copias de tus documentos.
- **Contraseñas y tokens guardados en claro** (Linux y macOS) en los archivos de Git, AWS, GitHub CLI, Docker, npm, PyPI, FileZilla, `.netrc`, `.pgpass` y en los archivos `.env` de la carpeta personal y del escritorio. Los valores nunca se muestran ni se envían.
- **Claves SSH sin frase de paso** (Linux y macOS) en `~/.ssh` (también PuTTY).
- **Contraseñas de los navegadores sin protección** (Linux y macOS): Firefox, LibreWolf y Thunderbird sin contraseña principal; Chrome, Edge, Brave y Vivaldi en Linux sin llavero (clave fija). BoxSentry solo comprueba la protección, **nunca lee ni descifra las contraseñas**.

En Windows no se hacen las comprobaciones de contraseñas, tokens y claves guardados: leer esos archivos es justo lo que hace el malware que roba datos, y los antivirus ponen en cuarentena cualquier programa que lo haga, aunque sea solo para comprobarlos.

### Navegadores
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox y LibreWolf (también Snap y Flatpak en Linux):
- versión instalada comparada con la última versión **estable** que se está distribuyendo de verdad (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): no se señalan las versiones de prueba ni las recién publicadas;
- versión de **Thunderbird** (estable o ESR);
- Navegación segura / protección contra phishing desactivada;
- modo solo HTTPS (Firefox);
- protección contra el rastreo: cookies de terceros, DNS seguro y un bloqueador de anuncios y rastreadores de código abierto (uBlock Origin, Privacy Badger…) y envío de estadísticas de uso al fabricante del navegador;
- extensiones con acceso a todos los sitios o permisos peligrosos.

BoxSentry solo lee archivos de configuración: **nunca accede a cookies ni historial**, y de las contraseñas guardadas solo comprueba si están protegidas, sin leerlas.

### Privacidad
- **Datos enviados al fabricante**: Windows (ID de publicidad, datos de diagnóstico opcionales, experiencias personalizadas, reconocimiento de voz en línea, ubicación), macOS (análisis del Mac, anuncios personalizados, mejora de Siri), Linux (popularity-contest, whoopsie, ubuntu-report, ABRT, comentarios de KDE, servicios de ubicación de GNOME).
- **Cámara, micrófono y ubicación**: los programas que los usaron en los últimos 30 días (Windows).
- **Bluetooth** visible para otros dispositivos, o encendido sin dispositivos vinculados (Linux).
- **Apps Flatpak** que pueden leer toda la carpeta personal o el sistema, con consejos para limitarlas con Flatseal.
- **Fotos con ubicación GPS**: BoxSentry busca las coordenadas en las fotos (JPEG, HEIC/HEIF, AVIF, PNG, WebP, TIFF, DNG) de una carpeta y, si lo pides, las quita. Solo se borra la ubicación: la imagen no se recomprime y el archivo conserva tamaño y fecha. Todo ocurre en el equipo.

### Red
- **IP pública** en [Shodan InternetDB](https://internetdb.shodan.io): puertos abiertos, vulnerabilidades conocidas (CVE) y señales de cámaras o grabadores de vídeo visibles desde internet.
- **UPnP del router**: lista de puertos abiertos automáticamente, con un aviso si apuntan a una cámara.
- **Cámaras en la red local** mediante ONVIF (WS-Discovery).
- **Wi-Fi en uso**: aviso si la red está abierta o usa protecciones obsoletas como WEP o WPA.
- **Tu conexión**: IP local (asignada por el router o configurada a mano), router, IP pública IPv4 e IPv6 (con una indicación de si es probablemente fija o dinámica), operador, nombre inverso y si hay CGNAT o un segundo router.
- **Servidores DNS**: quién responde a tus peticiones DNS (router, operador o servicios conocidos como Cloudflare y Quad9), con aviso si el servidor es desconocido, señal típica de DNS secuestrados por malware o por un router manipulado.
- **Prueba de velocidad** a petición (descarga, subida, latencia y jitter) con los servidores de prueba de Cloudflare: no forma parte de la revisión completa y no cuenta en la puntuación.

BoxSentry solo analiza tu IP pública y la red a la que está conectado el equipo.
- **DNS falsificado**: compara las respuestas del DNS en uso para nombres con direcciones fijas (1.1.1.1, 8.8.8.8, 9.9.9.9) para detectar un router comprometido; también avisa de los operadores que redirigen las direcciones erróneas a páginas publicitarias.
- **Dispositivos en la red**: quién está conectado (nombre, fabricante, IP, MAC), con los dispositivos nuevos destacados. Sin escaneo de puertos: se lee la tabla ARP y se piden los nombres al router y por mDNS.

### Filtraciones e identidad
- **Correo electrónico** → [XposedOrNot](https://xposedornot.com) y la API pública de [LeakCheck](https://leakcheck.io): filtraciones de datos en las que aparece y qué datos quedaron expuestos.
- **Número de teléfono** → ningún servicio gratuito ofrece la búsqueda de números de teléfono mediante API. Con una clave de **LeakCheck Pro** (opcional, guardada solo en tu equipo) BoxSentry comprueba el número automáticamente; sin clave te muestra cómo proteger tu número y la comprobación gratuita que puedes hacer en el navegador.
- **Registro pubblico delle opposizioni**: para números italianos, cómo inscribirse para bloquear las llamadas comerciales.
- **Contraseña** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) con *k-anonimato*: la contraseña se convierte en un hash SHA-1 en tu equipo y al servicio **solo le llegan los 5 primeros caracteres del hash**. La contraseña nunca sale de tu equipo y se borra de la memoria tras la comprobación.
- **Robustez de la contraseña** calculada en tu equipo con [zxcvbn](https://github.com/dropbox/zxcvbn) (puntuación y tiempo estimado para adivinarla).
- **Correo sospechoso** → pega el remitente de un mensaje que has recibido (con el nombre, p. ej. `PayPal <aviso@pay-pal.xyz>`) y BoxSentry te dice si probablemente es falso. En tu ordenador busca imitaciones de bancos, Correos, mensajerías, organismos públicos y servicios conocidos: letras cambiadas (`paypa1.com`), caracteres de otros alfabetos, errores de escritura (`amazom.es`), una marca dentro de un dominio no oficial (`correos.es.envio-pendiente.net`), un nombre de remitente que no coincide con la dirección, buzones gratuitos que se hacen pasar por empresas y extensiones preferidas por los estafadores. En línea, con servicios gratuitos sin clave, comprueba si el dominio existe y recibe correos, si tiene SPF y DMARC (DNS-over-HTTPS de Cloudflare), desde cuándo está registrado ([RDAP](https://rdap.org)), si es un servicio de correo desechable ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) y si la dirección está denunciada en [StopForumSpam](https://www.stopforumspam.com). El resultado no cuenta en la puntuación de seguridad.
- **Tu dominio de correo** → SPF, DKIM (selectores más comunes), DMARC, MX y DNSSEC, para saber si alguien puede enviar correo haciéndose pasar por tu dominio. Solo se leen registros DNS públicos. El resultado no cuenta en la puntuación.
- **Verificación en dos pasos**: para los servicios afectados por una filtración, el enlace a la guía para activarla, de [2fa.directory](https://2fa.directory).

Las comprobaciones de correo y contraseña usan servicios gratuitos que no requieren clave API.

### Informe de seguridad
El botón **Exportar informe** guarda un informe HTML con una puntuación de seguridad (0–100), la lista de prioridades y la solución de cada problema. Se abre en cualquier navegador y se puede imprimir o guardar como PDF. En el informe los correos y números de teléfono aparecen parcialmente ocultos.

Desde el terminal (también en un servidor por SSH): `boxsentry --cli` (informe de texto), `boxsentry --json` (resultados en JSON), `boxsentry --report informe.html`, `boxsentry --help`. Código de salida: 0 = sin problemas, 1 = problemas por resolver, 2 = problemas graves.

### Herramientas
- **Comprobar un enlace** recibido por correo, SMS o WhatsApp, sin abrirlo: nombres de bancos y servicios usados por sitios no oficiales (PayPal, Amazon, Poste, Intesa, UniCredit…), nombres casi iguales, caracteres engañosos, direcciones numéricas, enlaces acortados (se ve adónde llevan), antigüedad del dominio (RDAP) y listas públicas de phishing (OpenPhish, Phishing Army).
- **Comprobar un archivo descargado** (también arrastrándolo a la ventana): solo se busca la huella del archivo en el Malware Hash Registry de Team Cymru y en CIRCL hashlookup, con enlace a VirusTotal. El archivo nunca sale del equipo.
- **Generador de contraseñas y frases de paso**, todo en local, con una estimación de la robustez.

### Historial y análisis automático
- **Evolución**: tras cada revisión completa, el Resumen la compara con la anterior (puntuación, problemas resueltos y nuevos) y muestra el gráfico de las últimas puntuaciones. El historial (fecha, puntuación y títulos de los problemas) se queda en el equipo y se borra en Ajustes.
- **Análisis automático** cada día o cada semana, desde Ajustes: BoxSentry revisa el equipo sin abrir la ventana y avisa con una notificación solo si encuentra problemas nuevos o graves. Usa un temporizador systemd del usuario (Linux), una tarea programada (Windows) o un LaunchAgent (macOS), sin permisos de administrador.
- **Ignorar un problema** que conoces y aceptas (botón «Ignorar»). Deja de contar en la puntuación, el informe y el análisis automático, y queda al final de su sección, desde donde se puede restaurar.
- **Vigilancia** durante el análisis automático: notificación cuando un correo elegido aparece en una filtración nueva o cuando un dispositivo nuevo se conecta a la red.

### Actualizaciones, tema y transparencia
- **Actualizaciones automáticas:** al iniciar, BoxSentry comprueba en GitHub si hay una versión nueva y la instala con el botón «Actualizar ahora», sea cual sea el tipo de instalación (portable, instalador, app de macOS, AppImage, .deb/.rpm). Cada archivo se verifica con su huella SHA-256 publicada; si no coincide, la actualización se rechaza. La comprobación al iniciar se puede desactivar en Ajustes.
- **Tema claro, oscuro o como el sistema**, con el botón de la esquina inferior izquierda o desde Ajustes. El tema predeterminado es el oscuro.
- **Aviso en el primer inicio** que explica qué se queda en el equipo y qué se envía, y a qué servicios. Se puede volver a leer desde «Acerca de» → «Cómo funciona el análisis».

## Descarga

Descarga la última versión desde la página de [Releases](https://github.com/marcogiannini/boxsentry/releases/latest). Para cada sistema hay una versión **portable** (se ejecuta sin instalar nada y guarda sus ajustes en su propia carpeta) y una **instalable**.

| Sistema | Portable | Instalable |
|---|---|---|
| Windows 10/11 (64 bits) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel y Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows:** SmartScreen puede mostrar un aviso porque el ejecutable no está firmado: haz clic en «Más información» → «Ejecutar de todas formas». El instalador no necesita permisos de administrador (instala para el usuario actual) y se puede desinstalar desde Configuración → Aplicaciones. Algunos antivirus (por ejemplo Bitdefender) pueden marcar por error un programa nuevo y sin firmar: puedes verificar el archivo con `SHA256SUMS.txt` y notificar el falso positivo al fabricante del antivirus.

**macOS:** la app no está firmada con un certificado de Apple. La primera vez, haz clic derecho en BoxSentry → Abrir, o ve a Ajustes del Sistema → Privacidad y seguridad → Abrir igualmente.

**Linux (AppImage):** ejecuta `chmod +x BoxSentry-*.AppImage` y ábrelo con doble clic.

## Compilar desde el código fuente

Necesitas [Rust](https://rustup.rs) (una versión estable reciente).

```bash
# Linux: dependencias para la interfaz gráfica
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Sin interfaz gráfica:

```bash
cargo run --release -- --cli                    # informe de texto en el terminal
cargo run --release -- --report informe.html    # informe HTML
cargo run --release -- --json                   # resultados en JSON
```

## Publicar una nueva versión

Todo es automático con GitHub Actions:

1. Actualiza `version` en `Cargo.toml` (p. ej. `0.2.0`).
2. Opcional: escribe las novedades en `.github/release-notes/v0.2.0.md`.
3. Haz commit y push a `main`.

GitHub compila las versiones portables e instalables para Windows, macOS y Linux, crea la etiqueta `v0.2.0` y publica la Release con todos los archivos. Los paquetes se compilan igualmente en cada push (descargables desde la pestaña Actions); la Release solo se crea cuando cambia la versión.

## Traducciones

Los textos están en los archivos `locales/*.yml` (formato [rust-i18n](https://github.com/longbridge/rust-i18n)): cada clave contiene los 5 idiomas. Para corregir una traducción basta con editar el archivo YAML; para añadir un idioma, añade su código a cada clave y a `src/i18n.rs`.

## Estructura del código

```
src/
├── main.rs              inicio de la app y modos --cli / --json / --report / --background-scan
├── app.rs               interfaz gráfica (egui)
├── style.rs             colores, temas y componentes gráficos
├── i18n.rs              elección del idioma
├── config.rs            ajustes guardados (idioma, tema, clave de LeakCheck, análisis automático)
├── history.rs           historial de análisis
├── schedule.rs          análisis automático (systemd, Programador de tareas, launchd) y notificaciones
├── report.rs            informe HTML y de texto
├── model.rs             resultados (Finding), gravedad, áreas y puntuación
├── updater.rs           actualización automática verificada con SHA-256
├── util.rs              comandos del sistema, cliente HTTP, comparación de versiones
└── checks/
    ├── system/          Sistema: Windows, macOS, Linux, fin de soporte (eol.rs), puertos a la escucha, Docker,
    │                    hosts, proxy y certificados (trust.rs)
    ├── software.rs      programas por actualizar (winget, Homebrew) y vulnerabilidades conocidas (OSV.dev)
    ├── startup.rs       programas de inicio y tareas programadas
    ├── tools.rs         ClamAV y Lynis
    ├── access.rs        Acceso y datos: bloqueo de pantalla, inicio automático, copias, contraseñas y claves en claro
    ├── mozpass.rs       protección de las contraseñas guardadas en los navegadores
    ├── browser.rs       Navegadores: versiones, navegación segura, rastreo, extensiones
    ├── privacy.rs       Privacidad: telemetría, Bluetooth, permisos de Flatpak
    ├── photos.rs        fotos con ubicación GPS (búsqueda y eliminación)
    ├── network.rs       Red: Shodan InternetDB, UPnP, cámaras ONVIF, Wi-Fi
    ├── netinfo.rs       datos de la conexión y servidores DNS
    ├── speedtest.rs     prueba de velocidad
    ├── leaks.rs         Filtraciones e identidad: correo, teléfono y contraseña
    ├── sender.rs        remitentes sospechosos
    ├── link.rs          comprobación de un enlace sospechoso
    ├── filecheck.rs     comprobación de un archivo por su huella
    ├── passgen.rs       generador de contraseñas y frases de paso
    ├── lan.rs           dispositivos en la red
    └── domain.rs        SPF, DKIM, DMARC de un dominio
locales/                 traducciones (IT, EN, FR, DE, ES)
```

## Limitaciones

BoxSentry revisa el **estado de seguridad** del equipo: no es un antivirus ni sustituye a un escáner de vulnerabilidades profesional. Algunos resultados dependen de servicios externos que pueden cambiar o no estar disponibles temporalmente.

## Firma del código

Las versiones para Windows se firmarán gratis con [SignPath.io](https://about.signpath.io), con un certificado de [SignPath Foundation](https://signpath.org) (solicitud en curso: ver [SIGNING.md](SIGNING.md)).

- Solo se firman los archivos compilados por GitHub Actions a partir de este repositorio, para las versiones publicadas.
- Autor y aprobador de las firmas: Marco Giannini ([@marcogiannini](https://github.com/marcogiannini)).
- Privacidad: BoxSentry no transfiere más datos que los descritos en el aviso «Cómo funciona el análisis» y en la [política de privacidad](PRIVACY.md).

## Licencia

BoxSentry es software libre publicado con licencia [MIT](LICENSE) © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
