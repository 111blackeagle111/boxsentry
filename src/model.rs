//! Modello dei risultati: ogni controllo produce uno o più `Finding`.

use crate::tr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Tutto a posto.
    Ok,
    /// Informazione utile, nessuna azione necessaria.
    Info,
    /// Da sistemare quando possibile.
    Warning,
    /// Da sistemare subito.
    Critical,
}

impl Severity {
    pub fn label(self) -> String {
        match self {
            Severity::Ok => tr!("severity.ok"),
            Severity::Info => tr!("severity.info"),
            Severity::Warning => tr!("severity.warning"),
            Severity::Critical => tr!("severity.critical"),
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    System,
    /// Chi può entrare nel computer e come sono protetti i dati: blocco schermo, accesso
    /// automatico, backup, password e chiavi salvate senza protezione.
    Access,
    Browser,
    /// Cosa il computer e i programmi raccontano di te: telemetria, posizione, Bluetooth,
    /// permessi delle app, foto con le coordinate GPS.
    Privacy,
    Network,
    Leaks,
}

impl Category {
    pub const ALL: [Category; 6] = [Category::System, Category::Access, Category::Browser, Category::Privacy, Category::Network, Category::Leaks];

    pub fn label(self) -> String {
        match self {
            Category::System => tr!("category.system"),
            Category::Access => tr!("category.access"),
            Category::Privacy => tr!("category.privacy"),
            Category::Browser => tr!("category.browser"),
            Category::Network => tr!("category.network"),
            Category::Leaks => tr!("category.leaks"),
        }
    }

    /// Identificativo stabile (per lo storico delle scansioni).
    pub fn key(self) -> &'static str {
        match self {
            Category::System => "system",
            Category::Access => "access",
            Category::Browser => "browser",
            Category::Privacy => "privacy",
            Category::Network => "network",
            Category::Leaks => "leaks",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// Passi suggeriti per risolvere il problema.
    pub advice: Vec<String>,
}

impl Finding {
    pub fn new(category: Category, severity: Severity, title: impl Into<String>) -> Self {
        Self { category, severity, title: title.into(), detail: String::new(), advice: Vec::new() }
    }

    /// Chiave stabile per ricordare un problema ignorato: area + titolo senza i numeri (che
    /// cambiano da una scansione all'altra, es. "3 programmi…" → "programmi…").
    pub fn ignore_key(&self) -> String {
        let t: String = self.title.chars().filter(|c| !c.is_ascii_digit()).collect();
        format!("{}:{}", self.category.key(), t.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    pub fn advice(mut self, step: impl Into<String>) -> Self {
        self.advice.push(step.into());
        self
    }
}

/// Punteggio di sicurezza da 0 a 100.
pub fn score(findings: &[&Finding]) -> u32 {
    let penalty: u32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Critical => 15,
            Severity::Warning => 5,
            _ => 0,
        })
        .sum();
    100u32.saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoring() {
        let c = Finding::new(Category::System, Severity::Critical, "a");
        let w = Finding::new(Category::System, Severity::Warning, "b");
        let o = Finding::new(Category::System, Severity::Ok, "c");
        assert_eq!(score(&[]), 100);
        assert_eq!(score(&[&c, &w, &o]), 80);
        let many: Vec<&Finding> = std::iter::repeat_n(&c, 10).collect();
        assert_eq!(score(&many), 0);
    }
}
