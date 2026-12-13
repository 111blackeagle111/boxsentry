//! Generatore di password e passphrase, tutto sul computer (generatore casuale del sistema).

/// Numero casuale uniforme in 0..n (senza distorsioni).
fn below(n: u32) -> u32 {
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let mut b = [0u8; 4];
        if getrandom::fill(&mut b).is_err() {
            continue;
        }
        let x = u32::from_le_bytes(b);
        if x < limit {
            return x % n;
        }
    }
}

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "23456789";
const SYMBOLS: &str = "!#$%&*+-=?@_~";

/// Insieme dei caratteri: senza quelli che si confondono (l, I, 1, O, 0).
fn charset(symbols: bool) -> Vec<char> {
    let mut s = format!("{LOWER}{UPPER}{DIGITS}");
    if symbols {
        s.push_str(SYMBOLS);
    }
    s.chars().collect()
}

/// Password casuale con almeno una minuscola, una maiuscola, una cifra (e un simbolo).
pub fn password(len: usize, symbols: bool) -> String {
    let set = charset(symbols);
    loop {
        let p: String = (0..len).map(|_| set[below(set.len() as u32) as usize]).collect();
        let has = |group: &str| p.chars().any(|c| group.contains(c));
        if has(LOWER) && has(UPPER) && has(DIGITS) && (!symbols || has(SYMBOLS)) {
            return p;
        }
    }
}

/// Passphrase di parole inglesi (lista EFF da 7776 parole) con un numero in fondo.
pub fn passphrase(words: usize, sep: &str) -> String {
    let list = eff_wordlist::large::LIST;
    let mut v: Vec<String> = (0..words).map(|_| list[below(list.len() as u32) as usize].1.to_string()).collect();
    // Prima lettera maiuscola e una cifra: accettata anche dai siti che le richiedono.
    if let Some(first) = v.first_mut() {
        let mut c = first.chars();
        *first = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
    }
    format!("{}{sep}{}", v.join(sep), below(10))
}

/// Bit di casualità (quanto è difficile da indovinare).
pub fn password_bits(len: usize, symbols: bool) -> f64 {
    len as f64 * (charset(symbols).len() as f64).log2()
}

pub fn passphrase_bits(words: usize) -> f64 {
    words as f64 * (eff_wordlist::large::LIST.len() as f64).log2() + 10f64.log2()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generatore() {
        let p = password(20, true);
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        assert_ne!(password(16, false), password(16, false));
        let pp = passphrase(5, "-");
        assert_eq!(pp.split('-').count(), 6);
        assert!(passphrase_bits(6) > 77.0 && password_bits(16, true) > 90.0);
    }
}
