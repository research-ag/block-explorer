//! The cross-check format: checks dumped by bitcoin-primitives' scripts,
//! each with a verdict: the Motoko verifier's (`scripts/dump-checks.mo`),
//! 1 for a mined block's checks, which must all pass
//! (`scripts/dump-blocks.mo`), or the one `scripts/sample-checks.py`
//! expects for its mainnet sample and variants.
//!
//! One check per line, hex fields, the verdict (0 or 1) last:
//!
//! ```text
//! ecdsa KEY SIGHASH SIG R
//! schnorr KEY SIGHASH SIG R
//! taptweak INTERNAL TWEAK OUTPUT ODD R
//! multisig KEY,KEY,... SIGHASH:SIG,SIGHASH:SIG,... R   ("-" for none)
//! ```
//!
//! A line ending in a backslash continues on the next (Motoko's
//! `Debug.print` truncates at 512 characters). Comment lines (`#`) are
//! skipped.

use serde_bytes::ByteBuf;

use crate::{Check, Signed};

/// The checks in `text`, each with its dumped verdict.
pub fn parse_all(text: &str) -> Vec<(Check, bool)> {
    joined(text).iter().filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| parse(l)).collect()
}

pub fn unhex(s: &str) -> ByteBuf {
    assert!(s.len().is_multiple_of(2), "odd hex: {s}");
    ByteBuf::from((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>())
}

fn list(s: &str) -> Vec<&str> {
    if s == "-" { vec![] } else { s.split(',').collect() }
}

pub fn parse(line: &str) -> (Check, bool) {
    let f: Vec<&str> = line.split(' ').collect();
    let motoko = match *f.last().unwrap() {
        "1" => true,
        "0" => false,
        r => panic!("bad verdict {r}: {line}"),
    };
    let check = match f[0] {
        "ecdsa" => Check::Ecdsa { key: unhex(f[1]), sighash: unhex(f[2]), sig: unhex(f[3]) },
        "schnorr" => Check::Schnorr { key: unhex(f[1]), sighash: unhex(f[2]), sig: unhex(f[3]) },
        "taptweak" => Check::Taptweak { internal: unhex(f[1]), tweak: unhex(f[2]), output: unhex(f[3]), odd: f[4] == "1" },
        "multisig" => Check::Multisig {
            keys: list(f[1]).into_iter().map(unhex).collect(),
            sigs: list(f[2])
                .into_iter()
                .map(|p| {
                    let (h, s) = p.split_once(':').unwrap();
                    Signed { sighash: unhex(h), sig: unhex(s) }
                })
                .collect(),
        },
        k => panic!("unknown kind {k}: {line}"),
    };
    (check, motoko)
}

/// The lines, with pieces ending in a backslash joined to the next. Panics
/// if the text ends in such a piece: the dump was cut off.
fn joined(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for l in text.lines() {
        match l.strip_suffix('\\') {
            Some(piece) => cur.push_str(piece),
            None => {
                cur.push_str(l);
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    assert!(cur.is_empty(), "the dump ends in a continued line: {cur}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continued_lines() {
        assert_eq!(joined("a\\\nb\nc"), vec!["ab", "c"]);
    }

    #[test]
    #[should_panic(expected = "continued line")]
    fn cut_off_dump() {
        joined("a\\\nb\\\n");
    }
}

