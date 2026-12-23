//! Compile-time XOR encoding for detection content (YARA rules, IOC strings).
//!
//! A detection tool necessarily contains the very strings it looks for
//! (shadow-copy deletion commands, ransom-note phrases). Stored in plain text,
//! antivirus engines flag the tool itself as malware. These helpers encode the
//! content at compile time (the plain literal is only used during const
//! evaluation and is not emitted into the binary) and decode it at runtime.
//! This is not a security measure, only a way to avoid self-detection.

const KEY: u8 = 0xA7;

pub const fn enc<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] ^ KEY ^ (i as u8).wrapping_mul(31);
        i += 1;
    }
    out
}

pub fn dec(e: &[u8]) -> String {
    let bytes: Vec<u8> = e.iter().enumerate().map(|(i, b)| b ^ KEY ^ (i as u8).wrapping_mul(31)).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `obf!("text")` -> `String`, without the literal appearing in the binary.
#[macro_export]
macro_rules! obf {
    ($s:expr) => {{
        const N: usize = $s.len();
        const E: [u8; N] = $crate::obf::enc::<N>($s.as_bytes());
        $crate::obf::dec(&E)
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        assert_eq!(obf!("hello ทดสอบ"), "hello ทดสอบ");
        assert_eq!(obf!(""), "");
    }
}
