//! The verifier canister: stateless, one query. It verifies the signature
//! checks the explorer's script interpreter collects and returns whether
//! each passes. See README.md and verifier.did.

pub mod check;
pub mod dump;

pub use check::{Check, Signed};

/// Verifications per call, a multisig counting one per key: about 3.9B
/// instructions at most (README.md has the measurements), within the 5B
/// of a query, replicated ones included, and just under the 4B of a
/// round. Every transaction of a mainnet sample since block 400,000
/// (13.8M) fits one call; the largest needed 2,232.
pub const MAX_VERIFICATIONS: usize = 2_500;

/// Whether each check passes, or an error if they need more than
/// `MAX_VERIFICATIONS` verifications.
pub fn verify_all(checks: &[Check]) -> Result<Vec<bool>, String> {
    let cost: usize = checks.iter().map(Check::cost).sum();
    if cost > MAX_VERIFICATIONS {
        return Err(format!("{cost} verifications, more than {MAX_VERIFICATIONS}"));
    }
    Ok(checks.iter().map(Check::verify).collect())
}

#[ic_cdk::query]
fn verify(checks: Vec<Check>) -> Vec<bool> {
    verify_all(&checks).unwrap_or_else(|e| ic_cdk::trap(e))
}

/// `verify`, the instructions spent before verification (decoding the
/// argument) and the instructions verification took: calibration builds
/// only (`--features bench`).
#[cfg(feature = "bench")]
#[ic_cdk::query]
fn verify_counted(checks: Vec<Check>) -> (Vec<bool>, u64, u64) {
    let start = ic_cdk::api::performance_counter(0);
    let r = verify_all(&checks).unwrap_or_else(|e| ic_cdk::trap(e));
    (r, start, ic_cdk::api::performance_counter(0) - start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use candid::{Decode, Encode};

    // The canister's interface is the file the explorer builds against.
    #[test]
    fn candid_interface_matches_did_file() {
        use candid_parser::utils::{CandidSource, service_equal};
        candid::export_service!();
        let ours = __export_service();
        service_equal(CandidSource::Text(&ours), CandidSource::File(std::path::Path::new("verifier.did"))).unwrap();
    }

    #[test]
    fn checks_round_trip_through_candid() {
        let c = vec![
            Check::Taptweak { internal: vec![1; 32].into(), tweak: vec![2; 32].into(), output: vec![3; 32].into(), odd: true },
            Check::Multisig { keys: vec![vec![4; 33].into()], sigs: vec![Signed { sighash: vec![5; 32].into(), sig: vec![].into() }] },
        ];
        let bytes = Encode!(&c).unwrap();
        assert_eq!(Decode!(&bytes, Vec<Check>).unwrap(), c);
    }

    #[test]
    fn the_cap_counts_multisig_keys() {
        let ms = Check::Multisig { keys: vec![vec![].into(); 20], sigs: vec![] };
        let n = MAX_VERIFICATIONS / 20;
        assert_eq!(verify_all(&vec![ms.clone(); n]).unwrap(), vec![true; n]);
        assert!(verify_all(&vec![ms; n + 1]).is_err());
    }
}
