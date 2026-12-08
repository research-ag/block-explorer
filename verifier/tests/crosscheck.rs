//! The checks the Motoko interpreter collects from Bitcoin Core's and the
//! BIPs' vectors (tests/data/checks-core.txt, from bitcoin-primitives'
//! `scripts/dump-checks.mo`): this crate's verdict equals the Motoko
//! verifier's on every one, failing ones included.

use verifier::dump::parse_all;

#[test]
fn agrees_with_motoko_on_core_vectors() {
    let checks = parse_all(include_str!("data/checks-core.txt"));
    assert_eq!(checks.len(), 225);
    let mut failing = 0;
    for (check, motoko) in &checks {
        assert_eq!(check.verify(), *motoko, "{check:?}");
        if !motoko {
            failing += 1;
        }
    }
    assert_eq!(failing, 68);
}
