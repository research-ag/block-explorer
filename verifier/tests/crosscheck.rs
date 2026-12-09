//! Checks dumped by bitcoin-primitives' scripts, with verdicts this crate
//! must agree with, failing ones included:
//!   - tests/data/checks-core.txt: what the Motoko interpreter collects from
//!     Bitcoin Core's and the BIPs' vectors, with the Motoko verifier's
//!     verdicts (`scripts/dump-checks.mo`);
//!   - tests/data/checks-mainnet-sample.txt: the sample of mainnet checks
//!     and variants that the package's `test/Check.test.mo` verifies in
//!     Motoko, with the same verdicts (`scripts/sample-checks.py`).

use verifier::Check;
use verifier::dump::parse_all;

#[test]
fn agrees_with_motoko_on_core_vectors() {
    let checks = parse_all(include_str!("data/checks-core.txt"));
    assert_eq!(checks.len(), 225);
    let (mut failing, mut other_sizes) = (0, vec![]);
    for (check, motoko) in &checks {
        assert_eq!(check.verify(), *motoko, "{check:?}");
        if !motoko {
            failing += 1;
        }
        if let Check::Schnorr { sighash, .. } = check
            && sighash.len() != 32
        {
            other_sizes.push(sighash.len());
        }
    }
    assert_eq!(failing, 72);
    // BIP340's valid vectors of 0, 1, 17 and 100 bytes fail on both sides
    // as checks: a signature hash is 32 bytes.
    assert_eq!(other_sizes, [0, 1, 17, 100]);
}

#[test]
fn agrees_with_motoko_test_on_mainnet_sample() {
    let checks = parse_all(include_str!("data/checks-mainnet-sample.txt"));
    assert_eq!(checks.len(), 34);
    let mut failing = 0;
    for (check, expected) in &checks {
        assert_eq!(check.verify(), *expected, "{check:?}");
        if !expected {
            failing += 1;
        }
    }
    assert_eq!(failing, 16);
}
