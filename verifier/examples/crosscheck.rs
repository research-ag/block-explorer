//! Verifies checks dumped by bitcoin-primitives' `scripts/dump-checks.mo`
//! or `scripts/dump-blocks.mo` with this crate's code (natively) and
//! compares each verdict with the Motoko verifier's, failing ones
//! included. The format is `verifier::dump`'s.
//!
//!     cargo run --release --example crosscheck -- FILE...
//!
//! Prints a table per kind; exits 1 on any disagreement.

use std::collections::BTreeMap;

use verifier::Check;
use verifier::dump::parse_all;

fn main() {
    // kind -> (checks, passing, disagreements)
    let mut by_kind: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut disagree = 0;
    for path in std::env::args().skip(1) {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        for (check, motoko) in parse_all(&text) {
            let rust = check.verify();
            let kind = match check {
                Check::Ecdsa { .. } => "ecdsa",
                Check::Schnorr { .. } => "schnorr",
                Check::Multisig { .. } => "multisig",
                Check::Taptweak { .. } => "taptweak",
            }
            .to_string();
            let e = by_kind.entry(kind).or_default();
            e.0 += 1;
            if rust {
                e.1 += 1;
            }
            if rust != motoko {
                e.2 += 1;
                disagree += 1;
                eprintln!("disagree (Rust {rust}, Motoko {motoko}): {check:?}");
            }
        }
    }
    println!("| kind | checks | passing | failing | disagreements |");
    println!("|---|--:|--:|--:|--:|");
    for (k, (n, ok, d)) in &by_kind {
        println!("| {k} | {n} | {ok} | {} | {d} |", n - ok);
    }
    if disagree > 0 {
        std::process::exit(1);
    }
}
