//! Interfaccia grafica di BoxSentry (egui).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, TextureHandle, Vec2};
use zeroize::Zeroizing;

use crate::checks;
use crate::config::{Config, DISCLAIMER_VERSION, Theme};
use crate::history;
use crate::i18n;
use crate::model::{Category, Finding, Severity, score};
use crate::report;
use crate::schedule::{self, Freq};
use crate::style::{self, card, pal, pill, primary_button, weak};
use crate::tr;
use crate::updater::{self, InstallKind, Progress, Release, Restart};

static ICON_PNG: &[u8] = include_bytes!("../assets/boxsentry.png");
static LOGO_ON_DARK: &[u8] = include_bytes!("../assets/logo-on-dark.png");
static LOGO_ON_LIGHT: &[u8] = include_bytes!("../assets/logo-on-light.png");

type Tex = Option<(TextureHandle, Vec2)>;

/// Carica un'immagine PNG come texture egui.
fn texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Tex {
    let icon = eframe::icon_data::from_png_bytes(bytes).ok()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    Some((ctx.load_texture(name, img, egui::TextureOptions::LINEAR), Vec2::new(icon.width as f32, icon.height as f32)))
}

/// Disegna un'immagine alla larghezza indicata, mantenendo le proporzioni.
fn image(ui: &mut egui::Ui, tex: &Tex, width: f32) -> Option<egui::Response> {
    let (t, size) = tex.as_ref()?;
    let h = width * size.y / size.x;
    Some(ui.add(egui::Image::new((t.id(), Vec2::new(width, h)))))
}

enum UpdateState {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Installing(Release, Arc<Progress>),
    Failed(String),
}

enum UpdateMsg {
    Checked(Result<Option<Release>, String>),
    Installed(Result<Restart, String>),
}

fn apply_theme(ctx: &egui::Context, theme: Theme) {
    ctx.set_theme(match theme {
        Theme::System => egui::ThemePreference::System,
        Theme::Light => egui::ThemePreference::Light,
        Theme::Dark => egui::ThemePreference::Dark,
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Section(Category),
    Tools,
    Settings,
    About,
}

/// Ogni scansione gira in un thread separato.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Job {
    System,
    Access,
    Browser,
    Privacy,
    Network,
    Email,
    Phone,
    Password,
    /// Controllo di un indirizzo email sospetto ricevuto: non riguarda la sicurezza
    /// del computer, quindi non conta nel punteggio né nel report.
    Sender,
    /// Controllo SPF/DKIM/DMARC di un dominio: come sopra, non conta nel punteggio.
    Domain,
    /// Strumenti: controllo di un link e di un file (non contano nel punteggio).
    Link,
    File,
}

impl Job {
    fn category(self) -> Category {
        match self {
            Job::System => Category::System,
            Job::Access => Category::Access,
            Job::Browser => Category::Browser,
            Job::Privacy => Category::Privacy,
            Job::Network => Category::Network,
            Job::Email | Job::Phone | Job::Password | Job::Sender | Job::Domain | Job::Link | Job::File => Category::Leaks,
        }
    }

    /// Il risultato conta nel punteggio, nei contatori e nel report.
    fn scored(self) -> bool {
        !matches!(self, Job::Sender | Job::Domain | Job::Link | Job::File)
    }

    /// Scansione della sezione indicata (per le sezioni del computer).
    fn for_category(c: Category) -> Option<Job> {
        match c {
            Category::System => Some(Job::System),
            Category::Access => Some(Job::Access),
            Category::Browser => Some(Job::Browser),
            Category::Privacy => Some(Job::Privacy),
            Category::Network => Some(Job::Network),
            Category::Leaks => None,
        }
    }
}

const SCAN_JOBS: [Job; 5] = [Job::System, Job::Access, Job::Browser, Job::Privacy, Job::Network];

fn cat_icon(c: Category) -> &'static str {
    match c {
        Category::System => "💻",
        Category::Access => "🔐",
        Category::Browser => "🌐",
        Category::Privacy => "👁",
        Category::Network => "📡",
        Category::Leaks => "🔑",
    }
}

fn cat_description(c: Category) -> String {
    match c {
        Category::System => tr!("ui.section.system"),
        // Su Windows i controlli su password e chiavi salvate non ci sono (antivirus).
        Category::Access => tr!(if cfg!(windows) { "ui.section.access_win" } else { "ui.section.access" }),
        Category::Browser => tr!("ui.section.browser"),
        Category::Privacy => tr!("ui.section.privacy"),
        Category::Network => tr!("ui.section.network"),
        Category::Leaks => tr!("ui.leaks.intro"),
    }
}

/// Riassunto dello stato di una categoria (testo e colore).
fn cat_status(list: &[&Finding], running: bool, cat: Category, p: &style::Palette) -> (String, Color32) {
    if running {
        return (tr!("ui.scanning"), p.accent);
    }
    if list.is_empty() {
        return if cat == Category::Leaks { (tr!("home.cat.leaks_todo"), p.weak) } else { (tr!("home.cat.todo"), p.weak) };
    }
    let n = |s: Severity| list.iter().filter(|f| f.severity == s).count();
    let (c, w, i) = (n(Severity::Critical), n(Severity::Warning), n(Severity::Info));
    if c > 0 {
        (tr!(crate::i18n::plural("count.crit", c), n = c), p.crit)
    } else if w > 0 {
        (tr!(crate::i18n::plural("count.warn", w), n = w), p.warn)
    } else if i > 0 {
        (format!("{} · {}", tr!("home.cat.ok"), tr!(crate::i18n::plural("count.info", i), n = i)), p.ok)
    } else {
        (tr!("home.cat.ok"), p.ok)
    }
}

/// Estrae un comando da copiare da un consiglio ("… con: sudo apt upgrade").
fn command_in(text: &str) -> Option<String> {
    const STARTS: &[&str] = &[
        "sudo ", "csrutil ", "systemctl ", "flatpak ", "winget ", "brew ", "ssh-keygen ", "bluetoothctl ", "fwupdmgr ", "ubuntu-report ",
        "git config ", "chmod ", "Get-NetTCPConnection ", "Disable-LocalUser ", "spctl ", "softwareupdate ", "defaults ", "ufw ",
    ];
    let start = STARTS
        .iter()
        // Solo all'inizio di una parola ("flatpak" dentro "Flatpak" non conta).
        .filter_map(|k| text.match_indices(k).map(|(i, _)| i).find(|i| *i == 0 || text[..*i].ends_with([' ', ':', '«'])))
        .min()?;
    let mut cmd = &text[start..];
    for stop in [" (", "»", " — "] {
        if let Some(i) = cmd.find(stop) {
            cmd = &cmd[..i];
        }
    }
    Some(cmd.trim().trim_end_matches('.').to_string())
}

pub struct BoxSentryApp {
    tab: Tab,
    config: Config,
    results: HashMap<Job, Vec<Finding>>,
    running: HashSet<Job>,
    tx: Sender<(Job, Vec<Finding>)>,
    rx: Receiver<(Job, Vec<Finding>)>,
    email: String,
    phone: String,
    sender: String,
    domain: String,
    link: String,
    file: Option<PathBuf>,
    /// Generatore: passphrase (true) o password, lunghezza, simboli, parole, risultato.
    pg_phrase: bool,
    pg_len: usize,
    pg_symbols: bool,
    pg_words: usize,
    pg_out: Zeroizing<String>,
    lan: Arc<std::sync::Mutex<LanState>>,
    watch_email: String,
    password: Zeroizing<String>,
    key_input: Zeroizing<String>,
    status: Option<(bool, String)>,
    last_scan: Option<String>,
    icon: Tex,
    logo_dark: Tex,
    logo_light: Tex,
    disclaimer_open: bool,
    disclaimer_ack: bool,
    update: UpdateState,
    update_banner: bool,
    update_tx: Sender<UpdateMsg>,
    update_rx: Receiver<UpdateMsg>,
    install_kind: InstallKind,
    speed: Arc<std::sync::Mutex<SpeedState>>,
    /// Storico delle scansioni complete.
    history: Vec<history::Entry>,
    /// È in corso una scansione completa: alla fine va salvata nello storico.
    full_pending: bool,
    photos: Arc<std::sync::Mutex<PhotoState>>,
    photo_progress: Arc<AtomicUsize>,
    photo_cancel: Arc<AtomicBool>,
    photo_folder: Option<PathBuf>,
    photo_confirm: bool,
}

/// Stato della ricerca dei dispositivi sulla rete.
#[derive(Clone)]
enum LanState {
    Idle,
    Scanning,
    Done(Option<Vec<checks::lan::Device>>),
}

/// Stato della ricerca delle foto con la posizione.
#[derive(Clone)]
enum PhotoState {
    Idle,
    Scanning,
    Done(checks::photos::ScanResult),
    Removing(usize),
    Removed { ok: usize, failed: Vec<String> },
}

/// Stato della misura della velocità (fatta in un thread a parte).
#[derive(Clone)]
enum SpeedState {
    Idle,
    Running(checks::speedtest::Phase),
    Done(checks::speedtest::SpeedResult),
    Failed(String),
}

/// Larghezza massima del contenuto: oltre, le righe di testo diventano troppo lunghe da leggere.
const MAX_CONTENT_WIDTH: f32 = 1160.0;

impl BoxSentryApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config: Config) -> Self {
        style::install(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, config.theme);
        let (tx, rx) = channel();
        let (update_tx, update_rx) = channel();
        let key_input = Zeroizing::new(config.leakcheck_key.clone());
        let disclaimer_open = config.disclaimer_accepted < DISCLAIMER_VERSION;
        let check_updates = config.check_updates;
        let mut app = Self {
            tab: Tab::Home,
            config,
            results: HashMap::new(),
            running: HashSet::new(),
            tx,
            rx,
            email: String::new(),
            phone: String::new(),
            sender: String::new(),
            domain: String::new(),
            link: String::new(),
            file: None,
            pg_phrase: false,
            pg_len: 20,
            pg_symbols: true,
            pg_words: 6,
            pg_out: Zeroizing::new(String::new()),
            lan: Arc::new(std::sync::Mutex::new(LanState::Idle)),
            watch_email: String::new(),
            password: Zeroizing::new(String::new()),
            key_input,
            status: None,
            last_scan: None,
            icon: texture(&cc.egui_ctx, "icon", ICON_PNG),
            logo_dark: texture(&cc.egui_ctx, "logo-on-dark", LOGO_ON_DARK),
            logo_light: texture(&cc.egui_ctx, "logo-on-light", LOGO_ON_LIGHT),
            disclaimer_open,
            disclaimer_ack: false,
            update: UpdateState::Idle,
            update_banner: true,
            update_tx,
            update_rx,
            install_kind: updater::install_kind(),
            speed: Arc::new(std::sync::Mutex::new(SpeedState::Idle)),
            history: history::load(),
            full_pending: false,
            photos: Arc::new(std::sync::Mutex::new(PhotoState::Idle)),
            photo_progress: Arc::default(),
            photo_cancel: Arc::default(),
            photo_folder: checks::photos::default_folder(),
            photo_confirm: false,
        };
        if check_updates {
            app.check_updates(&cc.egui_ctx);
        }
        app
    }

    // -----------------------------------------------------------------------
    // Logica
    // -----------------------------------------------------------------------

    fn check_updates(&mut self, ctx: &egui::Context) {
        if matches!(self.update, UpdateState::Checking | UpdateState::Installing(..)) {
            return;
        }
        self.update = UpdateState::Checking;
        self.update_banner = true;
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tx.send(UpdateMsg::Checked(updater::check()));
            ctx.request_repaint();
        });
    }

    fn install_update(&mut self, release: Release, ctx: &egui::Context) {
        if !self.install_kind.can_self_update() {
            crate::util::open_path(&release.page);
            return;
        }
        let progress = Arc::new(Progress::default());
        self.update = UpdateState::Installing(release.clone(), progress.clone());
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        let kind = self.install_kind.clone();
        thread::spawn(move || {
            let _ = tx.send(UpdateMsg::Installed(updater::install(&release, &kind, progress)));
            ctx.request_repaint();
        });
    }

    fn set_theme(&mut self, theme: Theme, ctx: &egui::Context) {
        self.config.theme = theme;
        self.config.save();
        apply_theme(ctx, theme);
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if !self.running.insert(job) {
            return;
        }
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let email = self.email.clone();
        let phone = self.phone.clone();
        let sender = self.sender.clone();
        let domain = self.domain.clone();
        let link = self.link.clone();
        let file = self.file.as_ref().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        let key = self.config.leakcheck_key.clone();
        // La password viene spostata (non copiata) nel thread e azzerata dopo il controllo.
        let password = if job == Job::Password { Zeroizing::new(std::mem::take(&mut *self.password)) } else { Zeroizing::new(String::new()) };
        thread::spawn(move || {
            let res = match job {
                Job::System => checks::system::scan(),
                Job::Access => checks::access::scan(),
                Job::Browser => checks::browser::scan(),
                Job::Privacy => checks::privacy::scan(),
                Job::Network => checks::network::scan(),
                Job::Email => checks::leaks::check_email(&email),
                Job::Phone => checks::leaks::check_phone(&phone, &key),
                Job::Password => checks::leaks::check_password(password),
                Job::Sender => checks::sender::check(&sender),
                Job::Domain => checks::domain::check(&domain),
                Job::Link => checks::link::check(&link),
                Job::File => checks::filecheck::check(&file),
            };
            let _ = tx.send((job, res));
            ctx.request_repaint();
        });
    }

    fn start_full_scan(&mut self, ctx: &egui::Context) {
        self.full_pending = true;
        for job in SCAN_JOBS {
            self.start(job, ctx);
        }
    }

    /// Salva nello storico la scansione completa appena finita (solo le aree del computer,
    /// come la scansione automatica, così i punteggi sono confrontabili).
    fn save_history(&mut self) {
        let list: Vec<&Finding> = self.results.iter().filter(|(j, _)| SCAN_JOBS.contains(j)).flat_map(|(_, f)| f.iter()).filter(|f| !self.config.is_ignored(f)).collect();
        if list.is_empty() {
            return;
        }
        history::append(history::Entry::from_findings(&list, false));
        self.history = history::load();
    }

    fn set_auto_scan(&mut self, freq: Freq) {
        match schedule::apply(freq) {
            Ok(()) => {
                self.config.auto_scan = freq.as_str().to_string();
                self.config.save();
                self.status = Some((true, tr!(if freq == Freq::Off { "auto.disabled" } else { "auto.enabled" })));
            }
            Err(e) => self.status = Some((false, tr!("auto.error", error = e))),
        }
    }

    fn start_photo_scan(&mut self, ctx: &egui::Context) {
        let Some(folder) = self.photo_folder.clone() else { return };
        if let Ok(mut s) = self.photos.lock() {
            *s = PhotoState::Scanning;
        }
        self.photo_confirm = false;
        self.photo_progress.store(0, Ordering::Relaxed);
        self.photo_cancel.store(false, Ordering::Relaxed);
        let (state, progress, cancel, ctx) = (self.photos.clone(), self.photo_progress.clone(), self.photo_cancel.clone(), ctx.clone());
        thread::spawn(move || {
            let res = checks::photos::scan(&folder, progress, cancel);
            if let Ok(mut s) = state.lock() {
                *s = PhotoState::Done(res);
            }
            ctx.request_repaint();
        });
    }

    fn start_photo_removal(&mut self, list: Vec<checks::photos::PhotoGps>, ctx: &egui::Context) {
        self.photo_confirm = false;
        if let Ok(mut s) = self.photos.lock() {
            *s = PhotoState::Removing(list.len());
        }
        self.photo_progress.store(0, Ordering::Relaxed);
        let (state, progress, ctx) = (self.photos.clone(), self.photo_progress.clone(), ctx.clone());
        thread::spawn(move || {
            let (mut ok, mut failed) = (0, Vec::new());
            for (i, ph) in list.iter().enumerate() {
                match checks::photos::remove_gps(&ph.path) {
                    Ok(true) => ok += 1,
                    Ok(false) => failed.push(ph.path.display().to_string()),
                    Err(e) => failed.push(format!("{} ({e})", ph.path.display())),
                }
                progress.store(i + 1, Ordering::Relaxed);
            }
            if let Ok(mut s) = state.lock() {
                *s = PhotoState::Removed { ok, failed };
            }
            ctx.request_repaint();
        });
    }

    /// Risultati di un'area, esclusi i problemi ignorati dall'utente.
    fn findings(&self, cat: Category) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self
            .results
            .iter()
            .filter(|(j, _)| j.category() == cat && j.scored())
            .flat_map(|(_, f)| f.iter())
            .filter(|f| !self.config.is_ignored(f))
            .collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    /// Problemi di un'area che l'utente ha deciso di ignorare.
    fn ignored_findings(&self, cat: Category) -> Vec<Finding> {
        self.results
            .iter()
            .filter(|(j, _)| j.category() == cat && j.scored())
            .flat_map(|(_, f)| f.iter())
            .filter(|f| self.config.is_ignored(f))
            .cloned()
            .collect()
    }

    fn set_ignored(&mut self, key: String, ignore: bool) {
        self.config.ignored.retain(|k| *k != key);
        if ignore {
            self.config.ignored.push(key);
        }
        self.config.save();
        self.status = Some((true, tr!(if ignore { "ignore.done" } else { "ignore.restored" })));
    }

    fn all_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = Category::ALL.iter().flat_map(|c| self.findings(*c)).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    fn is_running(&self, cat: Category) -> bool {
        self.running.iter().any(|j| j.category() == cat)
    }

    fn scan_busy(&self) -> bool {
        SCAN_JOBS.iter().any(|j| self.running.contains(j))
    }

    fn problems(&self, cat: Category) -> usize {
        self.findings(cat).iter().filter(|f| f.severity >= Severity::Warning).count()
    }

    fn export_report(&mut self) {
        let html = report::html(&self.all_findings());
        let Some(path) = rfd::FileDialog::new()
            .set_title(tr!("ui.report.save_title"))
            .set_file_name(report::file_name())
            .add_filter("HTML", &["html"])
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, html) {
            Ok(()) => {
                crate::util::open_path(&path.to_string_lossy());
                self.status = Some((true, tr!("ui.report.saved", path = path.display())));
            }
            Err(e) => self.status = Some((false, tr!("ui.report.error", error = e))),
        }
    }

    fn logo(&self, ui: &egui::Ui) -> &Tex {
        if ui.visuals().dark_mode { &self.logo_dark } else { &self.logo_light }
    }

    fn change_language(&mut self, code: Option<String>, ctx: &egui::Context) {
        let effective = code.clone().unwrap_or_else(|| i18n::detect(&sys_locale::get_locale().unwrap_or_default()));
        i18n::set(&effective);
        self.config.language = code;
        self.config.save();
        // I risultati sono testi già tradotti: ripetiamo le scansioni di sistema, browser e rete.
        let jobs: Vec<Job> = SCAN_JOBS.into_iter().filter(|j| self.results.contains_key(j)).collect();
        for job in jobs {
            self.start(job, ctx);
        }
    }
}

// ---------------------------------------------------------------------------
// Schede dei risultati
// ---------------------------------------------------------------------------

/// Scheda di un problema: gravità, titolo, spiegazione e passaggi numerati per risolverlo.
/// `ignore`: se presente, mostra il pulsante «Ignora» e vi scrive la chiave del problema.
fn finding_card(ui: &mut egui::Ui, f: &Finding, with_category: bool, status: &mut Option<(bool, String)>, ignore: Option<&mut Option<String>>) {
    let p = pal(ui);
    let color = p.severity(f.severity);
    card(ui, Some(color), |ui| {
        ui.horizontal(|ui| {
            pill(ui, &f.severity.label(), color);
            if with_category {
                ui.label(RichText::new(format!("{}  {}", cat_icon(f.category), f.category.label())).color(p.weak));
            }
            if let Some(ignore) = ignore {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(format!("🙈 {}", tr!("ignore.button"))).on_hover_text(tr!("ignore.hint")).clicked() {
                        *ignore = Some(f.ignore_key());
                    }
                });
            }
        });
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(&f.title).strong().size(16.5)).wrap());
        if !f.detail.is_empty() {
            weak(ui, f.detail.clone());
        }
        if !f.advice.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new(tr!("common.how_to_fix")).strong().color(p.text));
            for (i, a) in f.advice.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).strong().color(p.accent));
                    ui.label(a);
                    if let Some(cmd) = command_in(a)
                        && ui.small_button(format!("📋 {}", tr!("common.copy"))).on_hover_text(&cmd).clicked()
                    {
                        ui.ctx().copy_text(cmd);
                        *status = Some((true, tr!("common.copied")));
                    }
                });
            }
        }
    });
    ui.add_space(10.0);
}

/// Elenco dei risultati di una sezione: prima i problemi, poi i suggerimenti, poi i controlli superati (raggruppati).
fn findings_list(ui: &mut egui::Ui, list: &[&Finding], id: &str, status: &mut Option<(bool, String)>, ignore: &mut Option<String>) {
    let p = pal(ui);
    for f in list.iter().filter(|f| f.severity != Severity::Ok) {
        finding_card(ui, f, false, status, Some(&mut *ignore));
    }
    let passed: Vec<&&Finding> = list.iter().filter(|f| f.severity == Severity::Ok).collect();
    if passed.is_empty() {
        return;
    }
    card(ui, Some(p.ok), |ui| {
        egui::CollapsingHeader::new(RichText::new(format!("✓  {}", tr!(crate::i18n::plural("section.passed", passed.len()), n = passed.len()))).strong().color(p.ok))
            .id_salt(("passed", id))
            .default_open(false)
            .show(ui, |ui| {
                for f in passed {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("✓").color(p.ok));
                        ui.label(&f.title);
                    });
                    if !f.detail.is_empty() {
                        ui.indent(("d", &f.title), |ui| weak(ui, f.detail.clone()));
                    }
                }
            });
    });
    ui.add_space(10.0);
}

// ---------------------------------------------------------------------------
// Interfaccia
// ---------------------------------------------------------------------------

impl eframe::App for BoxSentryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let was_busy = self.scan_busy();
        while let Ok((job, res)) = self.rx.try_recv() {
            self.running.remove(&job);
            self.results.insert(job, res);
        }
        if was_busy && !self.scan_busy() {
            self.last_scan = Some(chrono::Local::now().format("%H:%M").to_string());
            if self.full_pending {
                self.full_pending = false;
                self.save_history();
            }
        }
        while let Ok(msg) = self.update_rx.try_recv() {
            match msg {
                UpdateMsg::Checked(Ok(Some(r))) => self.update = UpdateState::Available(r),
                UpdateMsg::Checked(Ok(None)) => self.update = UpdateState::UpToDate,
                UpdateMsg::Checked(Err(e)) => self.update = UpdateState::Failed(e),
                UpdateMsg::Installed(Ok(restart)) => restart.run(),
                UpdateMsg::Installed(Err(e)) => self.update = UpdateState::Failed(e),
            }
        }
        let photos_busy = self.photos.lock().is_ok_and(|s| matches!(*s, PhotoState::Scanning | PhotoState::Removing(_)))
            || self.lan.lock().is_ok_and(|s| matches!(*s, LanState::Scanning));
        // File trascinato nella finestra: si controlla nella sezione Strumenti.
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).find(|p| !p.as_os_str().is_empty())) {
            self.file = Some(path);
            self.tab = Tab::Tools;
            self.running.remove(&Job::File);
            self.start(Job::File, &ctx);
        }
        if !self.running.is_empty() || photos_busy || matches!(self.update, UpdateState::Installing(..)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        self.disclaimer(&ctx);

        let p = pal(ui);
        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(232.0)
            .frame(egui::Frame::new().fill(p.sidebar).inner_margin(Margin::symmetric(12, 14)).stroke(Stroke::new(1.0, p.card_border)))
            .show(ui, |ui| self.sidebar(ui, &ctx));

        egui::CentralPanel::default_margins().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 20))).show(ui, |ui| {
            self.update_banner_ui(ui, &ctx);
            if let Some((ok, msg)) = self.status.clone() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(msg).color(if ok { p.ok } else { p.crit }));
                    if ui.small_button("✖").clicked() {
                        self.status = None;
                    }
                });
                ui.add_space(4.0);
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                // La larghezza massima non deve mai superare lo spazio visibile, altrimenti il
                // contenuto viene impaginato più largo della finestra e tagliato a destra.
                // Un po' di margine a destra lascia spazio alla barra di scorrimento.
                let w = (ui.available_width() - 12.0).clamp(200.0, MAX_CONTENT_WIDTH);
                ui.set_max_width(w);
                ui.set_width(w);
                match self.tab {
                    Tab::Home => self.home(ui, &ctx),
                    Tab::Section(Category::Leaks) => self.leaks(ui, &ctx),
                    Tab::Section(cat) => self.section(ui, cat, &ctx),
                    Tab::Tools => self.tools(ui, &ctx),
                    Tab::Settings => self.settings(ui, &ctx),
                    Tab::About => self.about(ui),
                }
                ui.add_space(20.0);
            });
        });
    }
}

impl BoxSentryApp {
    fn sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.horizontal(|ui| {
            image(ui, &self.icon, 36.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("BoxSentry").strong().size(19.0));
                ui.label(RichText::new(tr!("ui.tagline")).size(12.0).color(p.weak));
            });
        });
        ui.add_space(18.0);

        let total: usize = Category::ALL.iter().map(|c| self.problems(*c)).sum();
        let badge = |n: usize, cat: Option<Category>, me: &Self| -> Option<(usize, Color32)> {
            if n == 0 {
                return None;
            }
            let crit = match cat {
                Some(c) => me.findings(c).iter().any(|f| f.severity == Severity::Critical),
                None => me.all_findings().iter().any(|f| f.severity == Severity::Critical),
            };
            Some((n, if crit { p.crit } else { p.warn }))
        };
        if style::nav_item(ui, self.tab == Tab::Home, "🏠", &tr!("ui.tab.overview"), badge(total, None, self), self.scan_busy()).clicked() {
            self.tab = Tab::Home;
        }
        for cat in Category::ALL {
            let b = badge(self.problems(cat), Some(cat), self);
            if style::nav_item(ui, self.tab == Tab::Section(cat), cat_icon(cat), &cat.label(), b, self.is_running(cat)).clicked() {
                self.tab = Tab::Section(cat);
            }
        }
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        if style::nav_item(ui, self.tab == Tab::Tools, "🧰", &tr!("nav.tools"), None, self.running.contains(&Job::Link) || self.running.contains(&Job::File)).clicked() {
            self.tab = Tab::Tools;
        }
        let upd = matches!(self.update, UpdateState::Available(_)).then_some((1, p.info));
        if style::nav_item(ui, self.tab == Tab::Settings, "⚙", &tr!("nav.settings"), upd, false).clicked() {
            self.tab = Tab::Settings;
        }
        if style::nav_item(ui, self.tab == Tab::About, "ℹ", &tr!("ui.tab.about"), None, false).clicked() {
            self.tab = Tab::About;
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(format!("v{}", updater::current_version())).size(12.0).color(p.weak));
            let logo = self.logo(ui).clone();
            // Con la finestra bassa il logo lascerebbe poco spazio alle voci del menu.
            let room = ui.available_height() > 120.0;
            if let Some(r) = image(ui, &if room { logo } else { None }, 180.0) {
                let r = r.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.on_hover_text("www.marcosbox.com").clicked() {
                    crate::util::open_path("https://www.marcosbox.com");
                }
            }
            ui.add_space(6.0);
            // Cambio rapido del tema.
            let dark = ui.visuals().dark_mode;
            let (icon, tip, next) = if dark { ("☀", tr!("ui.theme.light"), Theme::Light) } else { ("🌙", tr!("ui.theme.dark"), Theme::Dark) };
            if ui.add(egui::Button::new(RichText::new(format!("{icon}  {tip}")).size(13.5)).min_size(Vec2::new(ui.available_width(), 30.0))).clicked() {
                self.set_theme(next, ctx);
            }
        });
    }

    // -----------------------------------------------------------------------
    // Home
    // -----------------------------------------------------------------------

    fn home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.label(RichText::new(tr!("home.title")).size(26.0).strong());
        weak(ui, tr!("home.subtitle"));
        ui.add_space(14.0);

        let all: Vec<Finding> = self.all_findings().into_iter().cloned().collect();
        let refs: Vec<&Finding> = all.iter().collect();
        let scanned = SCAN_JOBS.iter().any(|j| self.results.contains_key(j)) || !all.is_empty();
        let busy = self.scan_busy();
        // Durante la scansione il punteggio sarebbe parziale: lo mostriamo solo alla fine.
        let sc = (scanned && !busy).then(|| score(&refs));
        let grade = match sc {
            Some(s) if s >= 85 => tr!("report.grade.good"),
            Some(s) if s >= 60 => tr!("report.grade.fair"),
            Some(_) => tr!("report.grade.poor"),
            None => String::new(),
        };
        let count = |s: Severity| all.iter().filter(|f| f.severity == s).count();
        let counts = [
            (count(Severity::Critical), tr!(crate::i18n::plural("count.crit", count(Severity::Critical)), n = count(Severity::Critical)), p.crit),
            (count(Severity::Warning), tr!(crate::i18n::plural("count.warn", count(Severity::Warning)), n = count(Severity::Warning)), p.warn),
            (count(Severity::Info), tr!(crate::i18n::plural("count.info", count(Severity::Info)), n = count(Severity::Info)), p.info),
            (count(Severity::Ok), tr!(crate::i18n::plural("count.ok", count(Severity::Ok)), n = count(Severity::Ok)), p.ok),
        ];
        let mut start = false;
        let mut export = false;

        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                style::score_ring(ui, 160.0, sc, &tr!("home.out_of"), &grade);
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    ui.add_space(10.0);
                    if busy {
                        ui.label(RichText::new(tr!("ui.scanning")).strong().size(18.0));
                        ui.add_space(6.0);
                        for job in SCAN_JOBS {
                            let c = job.category();
                            ui.horizontal(|ui| {
                                if self.running.contains(&job) {
                                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                                } else {
                                    ui.label(RichText::new("✓").strong().color(p.ok));
                                }
                                ui.label(format!("{}  {}", cat_icon(c), c.label()));
                            });
                        }
                    } else {
                        let label = if scanned { tr!("home.rescan") } else { tr!("home.start") };
                        if primary_button(ui, &format!("▶  {label}"), true).clicked() {
                            start = true;
                        }
                        ui.add_space(6.0);
                        if let Some(t) = &self.last_scan {
                            weak(ui, tr!("home.last_scan", time = t));
                        } else {
                            weak(ui, tr!("home.duration"));
                        }
                        if scanned {
                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                for (n, text, color) in &counts {
                                    if *n > 0 {
                                        pill(ui, text, *color);
                                    }
                                }
                            });
                            ui.add_space(8.0);
                            if ui.button(tr!("ui.report.export")).on_hover_text(tr!("ui.report.hint")).clicked() {
                                export = true;
                            }
                        }
                    }
                });
            });
        });
        if start {
            self.start_full_scan(ctx);
        }
        if export {
            self.export_report();
        }
        ui.add_space(14.0);

        // Le quattro aree controllate.
        let mut go: Option<Category> = None;
        let cats: Vec<(Category, String, Color32)> = Category::ALL
            .iter()
            .map(|c| {
                let (s, col) = cat_status(&self.findings(*c), self.is_running(*c), *c, &p);
                (*c, s, col)
            })
            .collect();
        // Sei aree: tre schede per riga se c'è spazio, altrimenti due. Il testo di stato ha
        // sempre spazio per due righe, così le schede restano alte uguali.
        let ncols = if ui.available_width() >= 900.0 { 3 } else { 2 };
        let lines = 2.0;
        let status_h = ui.text_style_height(&egui::TextStyle::Body) * lines + 2.0;
        ui.columns(ncols, |cols| {
            for (i, (cat, status, color)) in cats.iter().enumerate() {
                let ui = &mut cols[i % ncols];
                let resp = card(ui, Some(*color), |ui| {
                    ui.horizontal_top(|ui| {
                        ui.label(RichText::new(cat_icon(*cat)).size(28.0));
                        // Il testo va a capo invece di uscire dalla scheda; a destra resta
                        // lo spazio per la freccia, disegnata dopo.
                        let text_w = (ui.available_width() - 22.0).max(60.0);
                        ui.vertical(|ui| {
                            ui.set_max_width(text_w);
                            ui.set_min_width(text_w);
                            ui.add(egui::Label::new(RichText::new(cat.label()).strong().size(17.0)).wrap());
                            ui.scope(|ui| {
                                ui.set_min_height(status_h);
                                ui.add(egui::Label::new(RichText::new(status).color(*color)).wrap());
                            });
                        });
                    });
                    // Tutta la larghezza della scheda: la freccia va sul bordo destro.
                    let r = egui::Rect::from_min_max(ui.min_rect().min, egui::pos2(ui.max_rect().right(), ui.min_rect().bottom()));
                    ui.painter().text(
                        egui::pos2(r.right() - 4.0, r.center().y),
                        egui::Align2::RIGHT_CENTER,
                        "›",
                        egui::FontId::proportional(26.0),
                        p.weak,
                    );
                    ui.interact(r, ui.scope_id().with(("open", i)), egui::Sense::click())
                });
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    go = Some(*cat);
                }
                ui.add_space(10.0);
            }
        });
        if let Some(c) = go {
            self.tab = Tab::Section(c);
        }
        if !busy {
            ui.add_space(4.0);
            self.history_card(ui);
        }

        // Priorità.
        let problems: Vec<&Finding> = all.iter().filter(|f| f.severity >= Severity::Warning).take(5).collect();
        if !problems.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(tr!("report.todo")).size(19.0).strong());
            ui.add_space(6.0);
            let mut status = self.status.take();
            let mut ignore = None;
            for f in problems {
                finding_card(ui, f, true, &mut status, Some(&mut ignore));
            }
            self.status = status;
            if let Some(key) = ignore {
                self.set_ignored(key, true);
            }
        } else if scanned && !busy {
            ui.add_space(8.0);
            card(ui, Some(p.ok), |ui| {
                ui.label(RichText::new(tr!("report.nothing")).strong().size(16.0).color(p.ok));
            });
        }
    }

    // -----------------------------------------------------------------------
    // Sezioni
    // -----------------------------------------------------------------------

    fn section_header(&self, ui: &mut egui::Ui, cat: Category) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(cat_icon(cat)).size(30.0));
            ui.label(RichText::new(cat.label()).size(26.0).strong());
        });
        weak(ui, cat_description(cat));
        ui.add_space(12.0);
    }

    fn section(&mut self, ui: &mut egui::Ui, cat: Category, ctx: &egui::Context) {
        let Some(job) = Job::for_category(cat) else { return };
        self.section_header(ui, cat);
        let running = self.running.contains(&job);
        let has = self.results.contains_key(&job);
        ui.horizontal(|ui| {
            let label = if has { tr!("section.rescan") } else { tr!("ui.scan") };
            if ui.add_enabled(!running, egui::Button::new(RichText::new(format!("↻  {label}")).strong())).clicked() {
                self.start(job, ctx);
            }
            if running {
                ui.add(egui::Spinner::new().color(pal(ui).accent));
                weak(ui, tr!("section.running"));
            }
        });
        ui.add_space(12.0);
        if cat == Category::Network {
            self.connection_cards(ui, ctx);
            self.lan_card(ui, ctx);
        }
        if cat == Category::Privacy {
            self.photos_card(ui, ctx);
        }
        let list: Vec<Finding> = self.findings(cat).into_iter().cloned().collect();
        let refs: Vec<&Finding> = list.iter().collect();
        if refs.is_empty() && !running {
            card(ui, None, |ui| weak(ui, tr!("ui.no_results")));
        }
        let mut status = self.status.take();
        let mut ignore = None;
        findings_list(ui, &refs, &format!("{job:?}"), &mut status, &mut ignore);
        self.status = status;
        if let Some(key) = ignore {
            self.set_ignored(key, true);
        }
        // Problemi ignorati: non contano nel punteggio, ma si possono ripristinare.
        let ignored = self.ignored_findings(cat);
        if !ignored.is_empty() {
            let p = pal(ui);
            let mut restore = None;
            card(ui, Some(p.weak), |ui| {
                egui::CollapsingHeader::new(RichText::new(format!("🙈  {}", tr!(crate::i18n::plural("ignore.list", ignored.len()), n = ignored.len()))).strong().color(p.weak))
                    .id_salt(("ignored", cat.key()))
                    .show(ui, |ui| {
                        weak(ui, tr!("ignore.list_desc"));
                        for f in &ignored {
                            ui.horizontal_wrapped(|ui| {
                                pill(ui, &f.severity.label(), p.severity(f.severity));
                                ui.label(&f.title);
                                if ui.small_button(tr!("ignore.restore")).clicked() {
                                    restore = Some(f.ignore_key());
                                }
                            });
                        }
                    });
            });
            ui.add_space(10.0);
            if let Some(key) = restore {
                self.set_ignored(key, false);
            }
        }
    }

    /// Scheda "Dispositivi sulla rete" nella sezione Rete.
    fn lan_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let state = self.lan.lock().map(|s| s.clone()).unwrap_or(LanState::Idle);
        let mut start = false;
        let mut remember: Option<Vec<checks::lan::Device>> = None;
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📶").size(24.0));
                ui.label(RichText::new(tr!("lan.title")).strong().size(17.0));
                info_tip(ui, "lan_info", tr!("lan.note"));
            });
            info_tip_text(ui, "lan_info");
            weak(ui, tr!("lan.desc"));
            ui.add_space(6.0);
            match &state {
                LanState::Idle => {
                    if primary_button(ui, &format!("🔍  {}", tr!("lan.search")), true).clicked() {
                        start = true;
                    }
                }
                LanState::Scanning => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("lan.scanning"));
                    });
                }
                LanState::Done(None) => {
                    ui.label(RichText::new(tr!("lan.no_network")).color(p.warn));
                    if ui.button(format!("↻  {}", tr!("lan.again"))).clicked() {
                        start = true;
                    }
                }
                LanState::Done(Some(list)) => {
                    let new = list.iter().filter(|d| d.new).count();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(tr!(crate::i18n::plural("lan.found", list.len()), n = list.len())).strong());
                        if new > 0 {
                            pill(ui, &tr!(crate::i18n::plural("lan.new_count", new), n = new), p.warn);
                        }
                    });
                    ui.add_space(4.0);
                    egui::Grid::new("lan_grid").num_columns(4).spacing([18.0, 6.0]).striped(true).show(ui, |ui| {
                        for d in list {
                            let icon = if d.is_router {
                                "📡"
                            } else if d.is_me {
                                "💻"
                            } else if d.random_mac {
                                "📱"
                            } else {
                                "🔌"
                            };
                            let mut name = d.name.clone().unwrap_or_else(|| "—".into());
                            if d.is_me {
                                name = format!("{name} ({})", tr!("lan.me"));
                            } else if d.is_router {
                                name = format!("{name} ({})", tr!("lan.router"));
                            }
                            ui.horizontal(|ui| {
                                ui.label(icon);
                                ui.label(RichText::new(name).strong());
                                if d.new {
                                    pill(ui, &tr!("lan.new"), p.warn);
                                }
                            });
                            let vendor = if d.random_mac { tr!("lan.private_mac") } else { d.vendor.clone().unwrap_or_else(|| "—".into()) };
                            ui.label(RichText::new(vendor).color(p.weak));
                            ui.label(&d.ip);
                            ui.label(RichText::new(&d.mac).monospace().color(p.weak));
                            ui.end_row();
                        }
                    });
                    ui.add_space(6.0);
                    weak(ui, tr!("lan.hint"));
                    ui.horizontal_wrapped(|ui| {
                        if new > 0 && ui.button(format!("✓  {}", tr!("lan.remember"))).clicked() {
                            remember = Some(list.clone());
                        }
                        if ui.button(format!("↻  {}", tr!("lan.again"))).clicked() {
                            start = true;
                        }
                    });
                }
            }
        });
        ui.add_space(12.0);
        if let Some(list) = remember {
            checks::lan::remember(&list);
            if let Ok(mut s) = self.lan.lock() {
                *s = LanState::Done(Some(list.into_iter().map(|mut d| {
                    d.new = false;
                    d
                }).collect()));
            }
        }
        if start {
            if let Ok(mut s) = self.lan.lock() {
                *s = LanState::Scanning;
            }
            let (state, ctx) = (self.lan.clone(), ctx.clone());
            thread::spawn(move || {
                let res = checks::lan::scan();
                if let Ok(mut s) = state.lock() {
                    *s = LanState::Done(res);
                }
                ctx.request_repaint();
            });
        }
    }

    /// Sezione Strumenti: controllo di un link, di un file e generatore di password.
    fn tools(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.label(RichText::new(format!("🧰  {}", tr!("nav.tools"))).size(26.0).strong());
        ui.add_space(4.0);
        weak(ui, tr!("tools.intro"));
        ui.add_space(14.0);
        let mut run: Option<Job> = None;

        // Link sospetto.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔗").size(24.0));
                ui.label(RichText::new(tr!("link.card")).strong().size(17.0));
                info_tip(ui, "tool_link", tr!("link.note"));
            });
            info_tip_text(ui, "tool_link");
            weak(ui, tr!("link.desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.link).hint_text("https://…").desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::link::valid(&self.link) && !self.running.contains(&Job::Link);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    run = Some(Job::Link);
                }
                if self.running.contains(&Job::Link) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::Link);

        // File scaricato.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📄").size(24.0));
                ui.label(RichText::new(tr!("file.card")).strong().size(17.0));
                info_tip(ui, "tool_file", tr!("file.note"));
            });
            info_tip_text(ui, "tool_file");
            weak(ui, tr!("file.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!self.running.contains(&Job::File), egui::Button::new(RichText::new(format!("📁  {}", tr!("file.choose"))).strong())).clicked()
                    && let Some(f) = rfd::FileDialog::new().set_title(tr!("file.choose")).pick_file()
                {
                    self.file = Some(f);
                    run = Some(Job::File);
                }
                if let Some(f) = &self.file {
                    ui.label(RichText::new(f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()).color(p.weak));
                }
                if self.running.contains(&Job::File) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::File);

        // Generatore di password.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔑").size(24.0));
                ui.label(RichText::new(tr!("gen.card")).strong().size(17.0));
            });
            weak(ui, tr!("gen.desc"));
            ui.add_space(6.0);
            let mut changed = false;
            ui.horizontal(|ui| {
                changed |= ui.selectable_value(&mut self.pg_phrase, false, tr!("gen.password")).changed();
                changed |= ui.selectable_value(&mut self.pg_phrase, true, tr!("gen.passphrase")).changed();
            });
            ui.horizontal_wrapped(|ui| {
                if self.pg_phrase {
                    changed |= ui.add(egui::Slider::new(&mut self.pg_words, 4..=10).text(tr!("gen.words"))).changed();
                } else {
                    changed |= ui.add(egui::Slider::new(&mut self.pg_len, 12..=64).text(tr!("gen.length"))).changed();
                    changed |= ui.checkbox(&mut self.pg_symbols, tr!("gen.symbols")).changed();
                }
            });
            let again = ui.button(format!("↻  {}", tr!("gen.new"))).clicked();
            if again || changed || self.pg_out.is_empty() {
                *self.pg_out = if self.pg_phrase { checks::passgen::passphrase(self.pg_words, "-") } else { checks::passgen::password(self.pg_len, self.pg_symbols) };
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::Label::new(RichText::new(self.pg_out.as_str()).monospace().size(17.0).strong()).wrap());
                if ui.button(format!("📋 {}", tr!("common.copy"))).clicked() {
                    ui.ctx().copy_text(self.pg_out.to_string());
                    self.status = Some((true, tr!("gen.copied")));
                }
            });
            let bits = if self.pg_phrase { checks::passgen::passphrase_bits(self.pg_words) } else { checks::passgen::password_bits(self.pg_len, self.pg_symbols) };
            let (txt, color) = if bits >= 80.0 { (tr!("gen.strong", bits = bits as u32), p.ok) } else { (tr!("gen.ok", bits = bits as u32), p.warn) };
            ui.label(RichText::new(txt).color(color));
        });
        if let Some(job) = run {
            self.start(job, ctx);
        }
    }

    /// Risultati di uno strumento (link o file), sotto la sua scheda.
    fn tool_results(&mut self, ui: &mut egui::Ui, job: Job) {
        let Some(list) = self.results.get(&job).cloned() else {
            ui.add_space(4.0);
            return;
        };
        let p = pal(ui);
        let mut status = self.status.take();
        for f in &list {
            if f.severity == Severity::Ok {
                card(ui, Some(p.ok), |ui| {
                    ui.label(RichText::new(format!("✓  {}", f.title)).strong().color(p.ok));
                    if !f.detail.is_empty() {
                        weak(ui, f.detail.clone());
                    }
                    for a in &f.advice {
                        weak(ui, format!("• {a}"));
                    }
                });
                ui.add_space(10.0);
            } else {
                finding_card(ui, f, false, &mut status, None);
            }
        }
        self.status = status;
        ui.add_space(6.0);
    }

    /// Andamento: confronto con la scansione precedente e grafico dei punteggi.
    fn history_card(&mut self, ui: &mut egui::Ui) {
        let Some(last) = self.history.last().cloned() else { return };
        let p = pal(ui);
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📈").size(22.0));
                ui.label(RichText::new(tr!("history.trend")).strong().size(17.0));
            });
            let prev = self.history.len().checked_sub(2).and_then(|i| self.history.get(i)).cloned();
            let Some(prev) = prev else {
                weak(ui, tr!("history.first", date = last.date_local(), score = last.score));
                return;
            };
            let delta = last.score as i64 - prev.score as i64;
            let (text, color) = match delta {
                d if d > 0 => (tr!("history.better", n = d), p.ok),
                d if d < 0 => (tr!("history.worse", n = -d), p.crit),
                _ => (tr!("history.same"), p.weak),
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(tr!("history.compare", date = prev.date_local()));
                ui.label(RichText::new(text).strong().color(color));
            });
            // Grafico dei punteggi delle ultime scansioni.
            let scores: Vec<u32> = self.history.iter().rev().take(20).rev().map(|e| e.score).collect();
            if scores.len() >= 2 {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().min(520.0), 54.0), egui::Sense::hover());
                let painter = ui.painter_at(rect);
                painter.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, p.card_border));
                let pts: Vec<egui::Pos2> = scores
                    .iter()
                    .enumerate()
                    .map(|(i, s)| egui::pos2(rect.left() + rect.width() * i as f32 / (scores.len() - 1) as f32, rect.bottom() - 4.0 - (rect.height() - 8.0) * *s as f32 / 100.0))
                    .collect();
                painter.add(egui::Shape::line(pts.clone(), Stroke::new(2.0, p.accent)));
                for pt in pts {
                    painter.circle_filled(pt, 3.0, p.accent);
                }
            }
            let (resolved, new) = history::diff(&prev, &last);
            if !resolved.is_empty() || !new.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    if !resolved.is_empty() {
                        pill(ui, &tr!(crate::i18n::plural("history.resolved", resolved.len()), n = resolved.len()), p.ok);
                    }
                    if !new.is_empty() {
                        pill(ui, &tr!(crate::i18n::plural("history.new", new.len()), n = new.len()), p.warn);
                    }
                });
                egui::CollapsingHeader::new(tr!("history.details")).id_salt("history_details").show(ui, |ui| {
                    for r in &resolved {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("✓").color(p.ok));
                            ui.label(r);
                        });
                    }
                    for n in &new {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("＋").color(p.warn));
                            ui.label(n);
                        });
                    }
                });
            }
        });
        ui.add_space(14.0);
    }

    /// Scheda "Foto con la posizione" nella sezione Privacy.
    fn photos_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let state = self.photos.lock().map(|s| s.clone()).unwrap_or(PhotoState::Idle);
        let mut scan = false;
        let mut remove: Option<Vec<checks::photos::PhotoGps>> = None;
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📍").size(24.0));
                ui.label(RichText::new(tr!("photos.title")).strong().size(17.0));
                info_tip(ui, "photos_info", tr!("photos.note"));
            });
            info_tip_text(ui, "photos_info");
            weak(ui, tr!("photos.desc"));
            ui.add_space(6.0);
            let idle = !matches!(state, PhotoState::Scanning | PhotoState::Removing(_));
            ui.horizontal_wrapped(|ui| {
                let folder = self.photo_folder.as_ref().map(|f| f.display().to_string()).unwrap_or_else(|| "-".into());
                ui.label(tr!("photos.folder", path = folder));
                if ui.add_enabled(idle, egui::Button::new(format!("📁  {}", tr!("photos.change")))).clicked()
                    && let Some(dir) = rfd::FileDialog::new().set_title(tr!("photos.change")).pick_folder()
                {
                    self.photo_folder = Some(dir);
                    if let Ok(mut s) = self.photos.lock() {
                        *s = PhotoState::Idle;
                    }
                }
            });
            ui.add_space(6.0);
            match &state {
                PhotoState::Idle => {
                    if primary_button(ui, &format!("🔍  {}", tr!("photos.search")), self.photo_folder.is_some()).clicked() {
                        scan = true;
                    }
                }
                PhotoState::Scanning => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("photos.scanning", n = self.photo_progress.load(Ordering::Relaxed)));
                        if ui.button(tr!("photos.stop")).clicked() {
                            self.photo_cancel.store(true, Ordering::Relaxed);
                        }
                    });
                }
                PhotoState::Done(res) => {
                    if res.found.is_empty() {
                        ui.label(RichText::new(format!("✓  {}", tr!("photos.none", n = res.scanned))).strong().color(p.ok));
                    } else {
                        ui.label(RichText::new(tr!(crate::i18n::plural("photos.found", res.found.len()), n = res.found.len(), total = res.scanned)).strong().color(p.warn));
                        let base = self.photo_folder.clone().unwrap_or_default();
                        egui::CollapsingHeader::new(tr!("photos.list")).id_salt("photos_list").show(ui, |ui| {
                            for ph in res.found.iter().take(300) {
                                ui.horizontal_wrapped(|ui| {
                                    let name = ph.path.strip_prefix(&base).unwrap_or(&ph.path).display().to_string();
                                    ui.label(name);
                                    let coords = format!("{:.4}, {:.4}", ph.lat, ph.lon);
                                    ui.hyperlink_to(RichText::new(format!("🗺 {coords}")).color(p.weak), format!("https://www.openstreetmap.org/?mlat={:.5}&mlon={:.5}#map=16/{:.5}/{:.5}", ph.lat, ph.lon, ph.lat, ph.lon));
                                });
                            }
                            if res.found.len() > 300 {
                                weak(ui, format!("… (+{})", res.found.len() - 300));
                            }
                        });
                        ui.add_space(6.0);
                        if self.photo_confirm {
                            ui.label(RichText::new(tr!("photos.confirm", n = res.found.len())).color(p.warn));
                            ui.horizontal(|ui| {
                                if ui.button(RichText::new(tr!("photos.confirm_yes")).strong()).clicked() {
                                    remove = Some(res.found.clone());
                                }
                                if ui.button(tr!("photos.cancel")).clicked() {
                                    self.photo_confirm = false;
                                }
                            });
                        } else if primary_button(ui, &format!("🧹  {}", tr!("photos.remove", n = res.found.len())), true).clicked() {
                            self.photo_confirm = true;
                        }
                    }
                    if res.truncated {
                        weak(ui, tr!("photos.truncated", n = res.scanned));
                    }
                    ui.add_space(4.0);
                    if ui.button(format!("↻  {}", tr!("photos.again"))).clicked() {
                        scan = true;
                    }
                }
                PhotoState::Removing(total) => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("photos.removing", n = self.photo_progress.load(Ordering::Relaxed), total = total));
                    });
                }
                PhotoState::Removed { ok, failed } => {
                    ui.label(RichText::new(format!("✓  {}", tr!("photos.removed", n = ok))).strong().color(p.ok));
                    if !failed.is_empty() {
                        ui.label(RichText::new(tr!("photos.failed", n = failed.len())).color(p.warn));
                        for f in failed.iter().take(20) {
                            weak(ui, format!("• {f}"));
                        }
                    }
                    if ui.button(format!("↻  {}", tr!("photos.again"))).clicked() {
                        scan = true;
                    }
                }
            }
        });
        ui.add_space(12.0);
        if scan {
            self.start_photo_scan(ctx);
        }
        if let Some(list) = remove {
            self.start_photo_removal(list, ctx);
        }
    }

    /// Schede "La tua connessione" e "Velocità della connessione" nella sezione Rete.
    fn connection_cards(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        use checks::netinfo::IpKind;
        let p = pal(ui);
        let wide = ui.available_width() >= 860.0;
        let info = checks::netinfo::last();
        let speed = self.speed.lock().map(|s| s.clone()).unwrap_or(SpeedState::Idle);
        let mut start_speed = false;

        let info_card = |ui: &mut egui::Ui| {
            card(ui, None, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("🔌").size(22.0));
                    ui.label(RichText::new(tr!("netinfo.title")).strong().size(17.0));
                });
                ui.add_space(4.0);
                let Some(i) = &info else {
                    weak(ui, tr!("netinfo.empty"));
                    return;
                };
                let dash = || "—".to_string();
                let local = if i.local_v4.is_empty() { dash() } else { i.local_v4.join(", ") };
                let assign = match i.dhcp {
                    Some(true) => tr!("netinfo.dhcp"),
                    Some(false) => tr!("netinfo.static"),
                    None => String::new(),
                };
                let kind = match i.ip_kind {
                    IpKind::ProbablyStatic => tr!("netinfo.ip.static"),
                    IpKind::ProbablyDynamic => tr!("netinfo.ip.dynamic"),
                    IpKind::Changed => tr!("netinfo.ip.changed"),
                    IpKind::SameSince(d) => tr!("netinfo.ip.same", days = d),
                    IpKind::Unknown => String::new(),
                };
                let mut rows: Vec<(String, String)> = vec![
                    (tr!("netinfo.row.local"), if assign.is_empty() { local } else { format!("{local} · {assign}") }),
                    (tr!("netinfo.row.gateway"), i.gateway.clone().unwrap_or_else(dash)),
                    (
                        tr!("netinfo.row.public"),
                        match &i.public_v4 {
                            Some(ip) if kind.is_empty() => ip.clone(),
                            Some(ip) => format!("{ip} · {kind}"),
                            None => dash(),
                        },
                    ),
                    (tr!("netinfo.row.ipv6"), i.public_v6.clone().or_else(|| i.local_v6.first().cloned()).unwrap_or_else(|| tr!("netinfo.ipv6.none"))),
                    (tr!("netinfo.row.isp"), i.isp.clone().unwrap_or_else(dash)),
                ];
                if let Some(r) = &i.rdns {
                    rows.push((tr!("netinfo.row.rdns"), r.clone()));
                }
                let dns = if i.dns.is_empty() {
                    dash()
                } else {
                    i.dns.iter().map(|d| format!("{} — {}", d.ip, checks::netinfo::dns_label(d))).collect::<Vec<_>>().join("\n")
                };
                rows.push((tr!("netinfo.row.dns"), dns));
                if let Some(c) = i.cgnat {
                    let v = if c { tr!("netinfo.cgnat.yes") } else { tr!("netinfo.cgnat.no") };
                    let v = match &i.router_wan {
                        Some(w) => format!("{v} · {}", tr!("netinfo.cgnat.router", ip = w)),
                        None => v,
                    };
                    rows.push((tr!("netinfo.row.cgnat"), v));
                }
                if let Some(ifc) = &i.iface {
                    rows.push((tr!("netinfo.row.iface"), ifc.clone()));
                }
                egui::Grid::new("netinfo_grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                    for (k, v) in rows {
                        ui.label(RichText::new(k).color(p.weak));
                        ui.add(egui::Label::new(RichText::new(v)).wrap());
                        ui.end_row();
                    }
                });
            });
        };

        let mut speed_card = |ui: &mut egui::Ui| {
            card(ui, None, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("🚀").size(22.0));
                    ui.label(RichText::new(tr!("speed.title")).strong().size(17.0));
                });
                ui.add_space(4.0);
                weak(ui, tr!("speed.desc"));
                ui.add_space(8.0);
                let running = matches!(speed, SpeedState::Running(_));
                ui.horizontal_wrapped(|ui| {
                    let label = if matches!(speed, SpeedState::Done(_)) { tr!("speed.again") } else { tr!("speed.start") };
                    if ui.add_enabled(!running, egui::Button::new(RichText::new(label).strong())).clicked() {
                        start_speed = true;
                    }
                    if let SpeedState::Running(ph) = &speed {
                        ui.add(egui::Spinner::new().color(p.accent));
                        weak(
                            ui,
                            match ph {
                                checks::speedtest::Phase::Ping => tr!("speed.phase.ping"),
                                checks::speedtest::Phase::Download => tr!("speed.phase.down"),
                                checks::speedtest::Phase::Upload => tr!("speed.phase.up"),
                            },
                        );
                    }
                });
                match &speed {
                    SpeedState::Done(r) => {
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            for (label, value, unit) in [
                                (tr!("speed.down"), format!("{:.0}", r.down_mbps), "Mbit/s"),
                                (tr!("speed.up"), format!("{:.0}", r.up_mbps), "Mbit/s"),
                                (tr!("speed.ping"), format!("{:.0}", r.ping_ms), "ms"),
                                (tr!("speed.jitter"), format!("{:.0}", r.jitter_ms), "ms"),
                            ] {
                                ui.vertical(|ui| {
                                    weak(ui, label);
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(value).size(26.0).strong());
                                        ui.label(RichText::new(unit).color(p.weak));
                                    });
                                });
                                ui.add_space(18.0);
                            }
                        });
                        if let Some(sv) = &r.server {
                            weak(ui, tr!("speed.server", server = sv));
                        }
                    }
                    SpeedState::Failed(e) => {
                        ui.add_space(6.0);
                        ui.label(RichText::new(e).color(p.warn));
                    }
                    _ => {}
                }
            });
        };

        if wide {
            ui.columns(2, |cols| {
                info_card(&mut cols[0]);
                speed_card(&mut cols[1]);
            });
        } else {
            info_card(ui);
            ui.add_space(12.0);
            speed_card(ui);
        }
        ui.add_space(12.0);

        if start_speed {
            if let Ok(mut s) = self.speed.lock() {
                *s = SpeedState::Running(checks::speedtest::Phase::Ping);
            }
            let state = self.speed.clone();
            let ctx = ctx.clone();
            thread::spawn(move || {
                let st = state.clone();
                let c2 = ctx.clone();
                let res = checks::speedtest::run(move |ph| {
                    if let Ok(mut s) = st.lock() {
                        *s = SpeedState::Running(ph);
                    }
                    c2.request_repaint();
                });
                if let Ok(mut s) = state.lock() {
                    *s = match res {
                        Ok(r) => SpeedState::Done(r),
                        Err(e) => SpeedState::Failed(e),
                    };
                }
                ctx.request_repaint();
            });
        }
    }

    fn email_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📧").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.email")).strong().size(17.0));
                info_tip(ui, "leak_info_1", tr!("ui.leaks.email_note"));
            });
            info_tip_text(ui, "leak_info_1");
            weak(ui, tr!("leaks.email_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.email).hint_text(tr!("ui.leaks.email_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::leaks::valid_email(&self.email) && !self.running.contains(&Job::Email);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Email);
                }
                if self.running.contains(&Job::Email) {
                    ui.spinner();
                }
            });
        });
    }

    fn phone_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>, goto: &mut bool) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📱").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.phone")).strong().size(17.0));
                let note = if self.config.leakcheck_key.is_empty() { tr!("ui.leaks.phone_note_nokey") } else { tr!("ui.leaks.phone_note_key") };
                info_tip(ui, "leak_info_2", note);
            });
            info_tip_text(ui, "leak_info_2");
            weak(ui, tr!("leaks.phone_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.phone).hint_text(tr!("ui.leaks.phone_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = !self.phone.trim().is_empty() && !self.running.contains(&Job::Phone);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Phone);
                }
                if self.running.contains(&Job::Phone) {
                    ui.spinner();
                }
                if self.config.leakcheck_key.is_empty() && ui.link(tr!("leaks.configure_key")).clicked() {
                    *goto = true;
                }
            });
        });
    }

    fn password_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔒").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.password")).strong().size(17.0));
                info_tip(ui, "leak_info_3", tr!("ui.leaks.password_note"));
            });
            info_tip_text(ui, "leak_info_3");
            weak(ui, tr!("leaks.password_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut *self.password).password(true).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = !self.password.is_empty() && !self.running.contains(&Job::Password);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Password);
                }
                if self.running.contains(&Job::Password) {
                    ui.spinner();
                }
            });
        });
    }

    fn sender_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔍").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.sender")).strong().size(17.0));
                info_tip(ui, "leak_info_4", tr!("ui.leaks.sender_note"));
            });
            info_tip_text(ui, "leak_info_4");
            weak(ui, tr!("leaks.sender_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.sender).hint_text(tr!("ui.leaks.sender_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::sender::valid(&self.sender) && !self.running.contains(&Job::Sender);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Sender);
                }
                if self.running.contains(&Job::Sender) {
                    ui.spinner();
                }
            });
        });
    }

    fn domain_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("✉").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.domain")).strong().size(17.0));
                info_tip(ui, "leak_info_5", tr!("ui.leaks.domain_note"));
            });
            info_tip_text(ui, "leak_info_5");
            weak(ui, tr!("leaks.domain_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.domain).hint_text(tr!("ui.leaks.domain_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::domain::valid(&self.domain) && !self.running.contains(&Job::Domain);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Domain);
                }
                if self.running.contains(&Job::Domain) {
                    ui.spinner();
                }
            });
        });
    }

    fn leaks(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        self.section_header(ui, Category::Leaks);
        let wide = ui.available_width() > 860.0;
        let mut run: Option<Job> = None;
        let mut goto_settings = false;
        if wide {
            ui.columns(2, |cols| {
                self.email_card(&mut cols[0], &mut run);
                self.phone_card(&mut cols[1], &mut run, &mut goto_settings);
            });
            ui.add_space(10.0);
            ui.columns(2, |cols| {
                self.password_card(&mut cols[0], &mut run);
                self.sender_card(&mut cols[1], &mut run);
            });
            ui.add_space(10.0);
            self.domain_card(ui, &mut run);
        } else {
            self.email_card(ui, &mut run);
            ui.add_space(10.0);
            self.phone_card(ui, &mut run, &mut goto_settings);
            ui.add_space(10.0);
            self.password_card(ui, &mut run);
            ui.add_space(10.0);
            self.sender_card(ui, &mut run);
            ui.add_space(10.0);
            self.domain_card(ui, &mut run);
        }
        if let Some(j) = run {
            self.start(j, ctx);
        }
        if goto_settings {
            self.tab = Tab::Settings;
        }

        ui.add_space(16.0);
        let mut status = self.status.take();
        for (job, title) in [(Job::Email, tr!("ui.leaks.email")), (Job::Phone, tr!("ui.leaks.phone")), (Job::Password, tr!("ui.leaks.password")), (Job::Sender, tr!("ui.leaks.sender")), (Job::Domain, tr!("ui.leaks.domain"))] {
            let Some(list) = self.results.get(&job).cloned() else { continue };
            ui.label(RichText::new(title).size(18.0).strong());
            ui.add_space(4.0);
            for f in &list {
                if f.severity == Severity::Ok {
                    card(ui, Some(p.ok), |ui| {
                        ui.label(RichText::new(format!("✓  {}", f.title)).strong().color(p.ok));
                        if !f.detail.is_empty() {
                            weak(ui, f.detail.clone());
                        }
                    });
                    ui.add_space(10.0);
                } else {
                    finding_card(ui, f, false, &mut status, None);
                }
            }
        }
        self.status = status;
    }

    // -----------------------------------------------------------------------
    // Impostazioni e informazioni
    // -----------------------------------------------------------------------

    fn settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.horizontal(|ui| {
            ui.label(RichText::new("⚙").size(30.0));
            ui.label(RichText::new(tr!("nav.settings")).size(26.0).strong());
        });
        ui.add_space(12.0);

        // Aspetto: tema e lingua.
        let mut new_theme: Option<Theme> = None;
        let mut new_lang: Option<Option<String>> = None;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("settings.appearance")).strong().size(17.0));
            ui.add_space(6.0);
            ui.label(tr!("ui.theme.label"));
            ui.horizontal_wrapped(|ui| {
                for (theme, label) in [
                    (Theme::Light, format!("☀  {}", tr!("ui.theme.light"))),
                    (Theme::Dark, format!("🌙  {}", tr!("ui.theme.dark"))),
                    (Theme::System, format!("💻  {}", tr!("ui.theme.system"))),
                ] {
                    if ui.add(egui::Button::selectable(self.config.theme == theme, label).min_size(Vec2::new(150.0, 34.0))).clicked() {
                        new_theme = Some(theme);
                    }
                }
            });
            ui.add_space(10.0);
            ui.label(tr!("ui.lang.label"));
            let current = self.config.language.clone();
            let selected_text = match &current {
                None => tr!("ui.lang.auto"),
                Some(c) => i18n::LANGUAGES.iter().find(|(code, _)| code == c).map(|(_, n)| n.to_string()).unwrap_or_default(),
            };
            egui::ComboBox::from_id_salt("lang").selected_text(selected_text).width(260.0).show_ui(ui, |ui| {
                if ui.selectable_label(current.is_none(), tr!("ui.lang.auto")).clicked() {
                    new_lang = Some(None);
                }
                for (code, name) in i18n::LANGUAGES {
                    if ui.selectable_label(current.as_deref() == Some(*code), *name).clicked() {
                        new_lang = Some(Some(code.to_string()));
                    }
                }
            });
            if new_lang.as_ref() == Some(&current) {
                new_lang = None;
            }
        });
        if let Some(t) = new_theme {
            self.set_theme(t, ctx);
        }
        if let Some(l) = new_lang {
            self.change_language(l, ctx);
        }
        ui.add_space(12.0);

        // Aggiornamenti.
        let mut install: Option<Release> = None;
        let mut check = false;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("update.section")).strong().size(17.0));
            ui.add_space(4.0);
            ui.label(tr!("common.version", v = updater::current_version()));
            if ui.checkbox(&mut self.config.check_updates, tr!("update.auto_check")).changed() {
                self.config.save();
            }
            ui.horizontal_wrapped(|ui| {
                let busy = matches!(self.update, UpdateState::Checking | UpdateState::Installing(..));
                if ui.add_enabled(!busy, egui::Button::new(tr!("update.check_now"))).clicked() {
                    check = true;
                }
                match &self.update {
                    UpdateState::Checking => {
                        ui.spinner();
                    }
                    UpdateState::UpToDate => {
                        ui.label(RichText::new(format!("✓ {}", tr!("update.uptodate"))).color(p.ok));
                    }
                    UpdateState::Available(r) => {
                        ui.label(RichText::new(tr!("update.available_short", new = r.version)).color(p.info));
                        if ui.button(RichText::new(tr!("update.install")).strong()).clicked() {
                            install = Some(r.clone());
                        }
                    }
                    UpdateState::Failed(e) => {
                        ui.label(RichText::new(tr!("update.failed", error = e)).color(p.warn));
                    }
                    _ => {}
                }
            });
            weak(ui, tr!("update.how"));
        });
        if check {
            self.check_updates(ctx);
        }
        if let Some(r) = install {
            self.install_update(r, ctx);
        }
        ui.add_space(12.0);

        // Scansione automatica e storico.
        let current = Freq::parse(&self.config.auto_scan);
        let mut set: Option<Freq> = None;
        let mut clear = false;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("auto.title")).strong().size(17.0));
            weak(ui, tr!("auto.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (freq, label) in [(Freq::Off, tr!("auto.off")), (Freq::Daily, tr!("auto.daily")), (Freq::Weekly, tr!("auto.weekly"))] {
                    if ui.add(egui::Button::selectable(current == freq, label).min_size(Vec2::new(150.0, 34.0))).clicked() && current != freq {
                        set = Some(freq);
                    }
                }
            });
            ui.add_space(4.0);
            weak(ui, tr!(if cfg!(windows) { "auto.how_win" } else if cfg!(target_os = "macos") { "auto.how_mac" } else { "auto.how_linux" }));
            // Cosa controllare in più durante la scansione automatica.
            ui.add_space(8.0);
            ui.label(RichText::new(tr!("watch.title")).strong());
            ui.horizontal_wrapped(|ui| {
                if ui.checkbox(&mut self.config.watch_devices, tr!("watch.devices")).changed() {
                    self.config.save();
                }
                if ui.small_button(tr!("watch.forget")).on_hover_text(tr!("watch.forget_hint")).clicked() {
                    checks::lan::forget_all();
                    self.status = Some((true, tr!("watch.forgotten")));
                }
            });
            weak(ui, tr!("watch.emails_desc"));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.watch_email).hint_text("nome@esempio.it").desired_width(260.0));
                let e = self.watch_email.trim().to_lowercase();
                let ok = checks::leaks::valid_email(&e) && !self.config.watch_emails.contains(&e);
                if ui.add_enabled(ok, egui::Button::new(tr!("watch.add"))).clicked() {
                    self.config.watch_emails.push(e);
                    self.config.save();
                    self.watch_email.clear();
                }
            });
            let mut remove = None;
            for (i, e) in self.config.watch_emails.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(format!("✉  {e}"));
                    if ui.small_button("✕").on_hover_text(tr!("watch.remove")).clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                self.config.watch_emails.remove(i);
                self.config.save();
            }
            if let Some(last) = self.history.iter().rev().find(|e| e.auto) {
                ui.add_space(4.0);
                ui.label(tr!("auto.last", date = last.date_local(), score = last.score));
            }
            ui.add_space(10.0);
            ui.label(RichText::new(tr!("history.title")).strong());
            ui.horizontal_wrapped(|ui| {
                weak(ui, tr!(crate::i18n::plural("history.count", self.history.len()), n = self.history.len()));
                if !self.history.is_empty() && ui.button(tr!("history.clear")).clicked() {
                    clear = true;
                }
            });
        });
        if let Some(f) = set {
            self.set_auto_scan(f);
        }
        if clear {
            history::clear();
            self.history.clear();
        }
        ui.add_space(12.0);

        // Chiave LeakCheck.
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("ui.leaks.key_title")).strong().size(17.0));
            weak(ui, tr!("ui.leaks.key_note"));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut *self.key_input).password(true).desired_width(320.0).hint_text("API key").margin(Margin::symmetric(8, 6)));
                if ui.button(tr!("ui.leaks.key_save")).clicked() {
                    self.config.leakcheck_key = self.key_input.trim().to_string();
                    self.config.save();
                    self.status = Some((true, tr!("ui.leaks.key_saved")));
                }
                if !self.config.leakcheck_key.is_empty() && ui.button(tr!("ui.leaks.key_remove")).clicked() {
                    self.config.leakcheck_key.clear();
                    self.key_input.clear();
                    self.config.save();
                }
            });
            ui.hyperlink_to(tr!("ui.leaks.key_get"), "https://leakcheck.io/pricing");
        });
        ui.add_space(12.0);

        // Privacy.
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("settings.privacy")).strong().size(17.0));
            weak(ui, tr!("disclaimer.privacy.1"));
            ui.add_space(4.0);
            if ui.button(format!("ℹ  {}", tr!("disclaimer.open"))).clicked() {
                self.disclaimer_open = true;
            }
        });
    }

    fn about(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let logo = self.logo(ui).clone();
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                image(ui, &self.icon, 72.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("BoxSentry").size(30.0).strong());
                    ui.label(RichText::new(tr!("common.version", v = updater::current_version())).color(p.weak));
                });
            });
            ui.add_space(6.0);
            ui.label(tr!("ui.about.desc"));
            ui.add_space(10.0);
            image(ui, &logo, 300.0);
            ui.horizontal_wrapped(|ui| {
                ui.hyperlink_to("www.marcosbox.com", "https://www.marcosbox.com");
                ui.label("·");
                ui.hyperlink_to("GitHub", "https://github.com/marcogiannini/boxsentry");
            });
        });
        ui.add_space(12.0);
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("ui.about.services")).strong().size(17.0));
            ui.add_space(4.0);
            for (name, url) in [
                ("XposedOrNot", "https://xposedornot.com"),
                ("Powered by LeakCheck", "https://leakcheck.io"),
                ("Have I Been Pwned – Pwned Passwords", "https://haveibeenpwned.com/Passwords"),
                ("Shodan InternetDB", "https://internetdb.shodan.io"),
                ("ipify", "https://www.ipify.org"),
            ] {
                ui.hyperlink_to(name, url);
            }
        });
        ui.add_space(12.0);
        let mut open = false;
        card(ui, None, |ui| {
            weak(ui, tr!("ui.about.disclaimer"));
            ui.add_space(4.0);
            weak(ui, tr!("ui.about.license"));
            ui.add_space(6.0);
            open = ui.button(format!("ℹ  {}", tr!("disclaimer.open"))).clicked();
        });
        if open {
            self.disclaimer_open = true;
        }
    }

    // -----------------------------------------------------------------------
    // Avviso iniziale e aggiornamenti
    // -----------------------------------------------------------------------

    /// Avviso sul funzionamento della scansione: al primo avvio e su richiesta.
    fn disclaimer(&mut self, ctx: &egui::Context) {
        if !self.disclaimer_open {
            return;
        }
        let first_time = self.config.disclaimer_accepted < DISCLAIMER_VERSION;
        egui::Modal::new(egui::Id::unique("boxsentry-disclaimer")).show(ctx, |ui| {
            let p = pal(ui);
            ui.set_max_width(680.0);
            ui.horizontal(|ui| {
                image(ui, &self.icon, 44.0);
                ui.label(RichText::new(tr!("disclaimer.title")).size(21.0).strong());
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.6).show(ui, |ui| {
                weak(ui, tr!("disclaimer.intro"));
                for (icon, head, keys) in [
                    ("💻", "disclaimer.local.title", &["disclaimer.local.1", "disclaimer.local.3", "disclaimer.local.2", "disclaimer.local.4"][..]),
                    (
                        "🌐",
                        "disclaimer.online.title",
                        &["disclaimer.online.ip", "disclaimer.online.versions", "disclaimer.online.email", "disclaimer.online.phone", "disclaimer.online.password", "disclaimer.online.domain", "disclaimer.online.tools", "disclaimer.online.watch", "disclaimer.online.updates"][..],
                    ),
                    ("🔒", "disclaimer.privacy.title", &["disclaimer.privacy.1", "disclaimer.privacy.2"][..]),
                    ("⚠", "disclaimer.limits.title", &["disclaimer.limits.1", "disclaimer.limits.2", "disclaimer.limits.3"][..]),
                ] {
                    ui.add_space(10.0);
                    ui.label(RichText::new(format!("{icon}  {}", rust_i18n::t!(head))).strong().size(16.0).color(p.text));
                    for k in keys {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("•").color(p.accent));
                            ui.label(rust_i18n::t!(*k).to_string());
                        });
                    }
                }
            });
            ui.separator();
            if first_time {
                ui.checkbox(&mut self.disclaimer_ack, tr!("disclaimer.ack"));
                ui.add_space(6.0);
                if primary_button(ui, &tr!("disclaimer.continue"), self.disclaimer_ack).clicked() {
                    self.config.disclaimer_accepted = DISCLAIMER_VERSION;
                    self.config.save();
                    self.disclaimer_open = false;
                }
            } else if ui.button(tr!("disclaimer.close")).clicked() {
                self.disclaimer_open = false;
            }
        });
    }

    /// Barra in cima alla pagina quando c'è un aggiornamento.
    fn update_banner_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let banner = |ui: &mut egui::Ui, color: Color32, add: &mut dyn FnMut(&mut egui::Ui)| {
            egui::Frame::new()
                .fill(color.gamma_multiply(0.14))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    add(ui);
                });
            ui.add_space(10.0);
        };
        let mut action: Option<Release> = None;
        let mut hide = false;
        let can = self.install_kind.can_self_update();
        match &self.update {
            UpdateState::Available(r) if self.update_banner => {
                banner(ui, p.info, &mut |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("🔔  {}", tr!("update.available", new = r.version, current = updater::current_version()))).strong());
                        let label = if can { tr!("update.install") } else { tr!("update.download") };
                        if ui.button(RichText::new(label).strong()).clicked() {
                            action = Some(r.clone());
                        }
                        if ui.button(tr!("update.notes")).clicked() {
                            crate::util::open_path(&r.page);
                        }
                        if ui.button(tr!("update.later")).clicked() {
                            hide = true;
                        }
                    });
                });
            }
            UpdateState::Installing(r, prog) => {
                banner(ui, p.info, &mut |ui| {
                    ui.label(RichText::new(tr!("update.installing", new = r.version)).strong());
                    ui.add(egui::ProgressBar::new(prog.fraction()).show_percentage().animate(true));
                });
            }
            UpdateState::Failed(e) if self.update_banner => {
                banner(ui, p.warn, &mut |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr!("update.failed", error = e));
                        if ui.button(tr!("update.download")).clicked() {
                            crate::util::open_path(updater::RELEASES_URL);
                        }
                        if ui.button("✖").clicked() {
                            hide = true;
                        }
                    });
                });
            }
            _ => {}
        }
        if hide {
            self.update_banner = false;
        }
        if let Some(r) = action {
            self.install_update(r, ctx);
        }
    }
}

/// Icona "ⓘ" con la spiegazione: compare passando il mouse sopra (senza dover tenere il
/// puntatore perfettamente fermo) e si apre o chiude anche con un clic, così funziona pure
/// con touchpad e schermi touch. Quando è aperta, il testo resta visibile sotto il titolo.
fn info_tip(ui: &mut egui::Ui, key: &str, text: impl Into<String>) {
    let text = text.into();
    let p = pal(ui);
    let id = egui::Id::unique(("info_tip", key));
    let open = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let resp = ui
        .add(egui::Button::new(RichText::new("ⓘ").size(17.0).color(if open { p.accent } else { p.weak })).frame(false).min_size(Vec2::splat(26.0)))
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let resp = if open { resp } else { resp.on_hover_text(&text) };
    if resp.clicked() {
        ui.ctx().data_mut(|d| d.insert_temp(id, !open));
    }
    if open {
        // Il testo va nella riga successiva della scheda.
        ui.ctx().data_mut(|d| d.insert_temp(id.with("text"), text));
    }
}

/// Testo della spiegazione aperta con un clic su "ⓘ", da mostrare sotto il titolo della scheda.
fn info_tip_text(ui: &mut egui::Ui, key: &str) {
    let id = egui::Id::unique(("info_tip", key));
    if ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
        && let Some(t) = ui.ctx().data(|d| d.get_temp::<String>(id.with("text")))
    {
        let p = pal(ui);
        egui::Frame::new()
            .fill(p.accent.gamma_multiply(0.08))
            .stroke(egui::Stroke::new(1.0, p.accent.gamma_multiply(0.35)))
            .corner_radius(8.0)
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(t).size(13.5)).wrap());
            });
        ui.add_space(4.0);
    }
}


#[cfg(test)]
mod tests {
    use super::command_in;

    #[test]
    fn commands() {
        assert_eq!(command_in("Fedora: sudo systemctl enable --now firewalld").as_deref(), Some("sudo systemctl enable --now firewalld"));
        assert_eq!(command_in("Ubuntu/Debian: sudo ufw enable (oppure installa gufw).").as_deref(), Some("sudo ufw enable"));
        assert_eq!(command_in("Riavvia ed esegui: csrutil enable").as_deref(), Some("csrutil enable"));
        assert_eq!(command_in("Attiva il firewall."), None);
    }
}
