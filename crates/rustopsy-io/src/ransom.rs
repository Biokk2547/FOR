//! Extraction of attacker contact details from a ransom note, used to fill
//! in identification services such as ID Ransomware / No More Ransom.
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RansomContacts {
    pub emails: Vec<String>,
    pub bitcoin: Vec<String>,
    pub monero: Vec<String>,
    pub onion: Vec<String>,
    pub tox: Vec<String>,
}

impl RansomContacts {
    pub fn is_empty(&self) -> bool {
        self.emails.is_empty() && self.bitcoin.is_empty() && self.monero.is_empty() && self.onion.is_empty() && self.tox.is_empty()
    }
    /// `(label, values)` pairs for display.
    pub fn groups(&self) -> [(&'static str, &[String]); 5] {
        [("Email", &self.emails), ("Bitcoin", &self.bitcoin), ("Monero", &self.monero), ("Onion", &self.onion), ("Tox ID", &self.tox)]
    }
}

/// Decodes note bytes that may be UTF-8, UTF-16 (LE/BE with BOM) or UTF-16LE without BOM.
pub fn decode_note(b: &[u8]) -> String {
    let utf16 = |le: bool, d: &[u8]| {
        let u: Vec<u16> = d.chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&u)
    };
    match b {
        [0xff, 0xfe, rest @ ..] => utf16(true, rest),
        [0xfe, 0xff, rest @ ..] => utf16(false, rest),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ if b.len() >= 8 && b.iter().skip(1).step_by(2).take(64).filter(|&&x| x == 0).count() * 10 >= b.len().min(128) / 2 * 8 => utf16(true, b),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut num: Vec<u8> = vec![0];
    for c in s.bytes() {
        let mut carry = B58.iter().position(|&x| x == c)? as u32;
        for d in num.iter_mut().rev() {
            carry += u32::from(*d) * 58;
            *d = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 { num.insert(0, (carry & 0xff) as u8); carry >>= 8; }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let first = num.iter().position(|&x| x != 0).unwrap_or(num.len());
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&num[first..]);
    Some(out)
}

/// Legacy (1… / 3…) Bitcoin address with a valid Base58Check checksum.
fn is_btc_legacy(s: &str) -> bool {
    if !(26..=35).contains(&s.len()) || !(s.starts_with('1') || s.starts_with('3')) { return false; }
    let Some(d) = base58_decode(s) else { return false };
    if d.len() != 25 { return false; }
    let h = Sha256::digest(Sha256::digest(&d[..21]));
    h[..4] == d[21..]
}

fn is_btc_bech32(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("bc1") && (14..=74).contains(&l.len()) && s.chars().all(|c| c.is_ascii_alphanumeric())
        && (s == l || s == s.to_ascii_uppercase())
        && l[3..].bytes().all(|c| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&c))
}

fn is_monero(s: &str) -> bool {
    (s.len() == 95 || s.len() == 106) && (s.starts_with('4') || s.starts_with('8')) && s.bytes().all(|c| B58.contains(&c))
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else { return false };
    !local.is_empty() && local.len() <= 64 && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
        && domain.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
        && domain.rsplit('.').next().is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
}

fn is_onion(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    let host = l.split('/').next().unwrap_or("");
    let Some(name) = host.strip_suffix(".onion") else { return false };
    let label = name.rsplit('.').next().unwrap_or("");
    (label.len() == 56 || label.len() == 16) && label.bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) { v.push(s); }
}

pub fn extract_contacts(text: &str) -> RansomContacts {
    let mut c = RansomContacts::default();
    let tokens = text.split(|ch: char| ch.is_whitespace() || "<>()[]{}\"',;|`".contains(ch));
    for raw in tokens {
        let t = raw.trim_matches(|ch: char| ".:!?*".contains(ch));
        let t = t.strip_prefix("mailto:").unwrap_or(t);
        let t_noscheme = t.trim_start_matches("http://").trim_start_matches("https://");
        if t.is_empty() { continue; }
        if is_email(t) {
            push_unique(&mut c.emails, t.to_ascii_lowercase());
        } else if is_onion(t_noscheme) {
            let host = t_noscheme.split('/').next().unwrap_or("").to_ascii_lowercase();
            push_unique(&mut c.onion, host);
        } else if is_btc_legacy(t) || is_btc_bech32(t) {
            push_unique(&mut c.bitcoin, t.to_string());
        } else if is_monero(t) {
            push_unique(&mut c.monero, t.to_string());
        } else if t.len() == 76 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            push_unique(&mut c.tox, t.to_ascii_uppercase());
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_all_contact_kinds() {
        let onion = "a".repeat(52) + "2345";
        let xmr = format!("4{}", "A".repeat(94));
        let tox = "0123456789ABCDEF".repeat(5)[..76].to_string();
        let note = format!(
            "Contact us: Support.Team@proton.me or (backup@onionmail.org).\n\
             Pay to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n\
             XMR: {xmr}\nChat: http://{onion}.onion/chat?id=1\nTox: {tox}\n\
             Not an address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb hello@localhost"
        );
        let c = extract_contacts(&note);
        assert_eq!(c.emails, vec!["support.team@proton.me", "backup@onionmail.org"]);
        assert_eq!(c.bitcoin, vec!["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]);
        assert_eq!(c.monero, vec![xmr]);
        assert_eq!(c.onion, vec![format!("{onion}.onion")]);
        assert_eq!(c.tox, vec![tox]);
    }

    #[test]
    fn bitcoin_checksum_rejects_typos() {
        assert!(is_btc_legacy("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(!is_btc_legacy("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));
        assert!(!is_btc_legacy("1AAAAAAAAAAAAAAAAAAAAAAAAAA"));
    }

    #[test]
    fn decodes_utf16_notes() {
        let text = "Email: x@y.com";
        let mut le = vec![0xff, 0xfe];
        le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_note(&le), text);
        let no_bom: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_note(&no_bom), text);
        assert_eq!(decode_note(text.as_bytes()), text);
        assert!(extract_contacts(&decode_note(&le)).emails.contains(&"x@y.com".to_string()));
    }
}
