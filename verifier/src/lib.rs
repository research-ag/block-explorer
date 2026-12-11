//! The verifier canister. It verifies the signature checks the explorer's
//! script interpreter collects and returns whether each passes: for free
//! in the query `verify`, and for the cycles a call carries in the update
//! `verify_paid`. Its only state is the counters of `verify_paid`
//! (stats.rs), which the query `stats` returns. See README.md and
//! verifier.did.

pub mod check;
pub mod dump;
pub mod stats;

pub use check::{Check, Signed};
pub use stats::Stats;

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

/// What the IC charges the verifier for a message it executes: the
/// execution fee, and 1 cycle per instruction (a Wasm32 canister on a
/// 13-node subnet). The spec's step 2b measured the rate.
pub const MESSAGE_FEE: u128 = 5_000_000;
pub const CYCLES_PER_INSTRUCTION: u128 = 1;

/// What `verify_paid` keeps over that cost, in percent: for the idle
/// burn (about 9B cycles a day) and a small rise in the IC's fees.
pub const MARGIN_PERCENT: u128 = 5;

/// The cycles a `verify_paid` call must carry: more than the price of
/// any call within `MAX_VERIFICATIONS` (at most about 4.6B, see
/// `WORST_INSTRUCTIONS` in the tests). The verifier keeps the price and
/// the IC refunds the rest.
pub const DEPOSIT: u128 = 5_000_000_000;

/// The price of a `verify_paid` call that took `instructions`: the
/// message's cost to the verifier plus the margin, rounded up.
pub fn price(instructions: u64) -> u128 {
    let cost = MESSAGE_FEE + instructions as u128 * CYCLES_PER_INSTRUCTION;
    (cost * (100 + MARGIN_PERCENT)).div_ceil(100)
}

/// Whether a call that carries `available` cycles may run: it must carry
/// `DEPOSIT`.
pub fn deposit_check(available: u128) -> Result<(), String> {
    if available < DEPOSIT {
        return Err(format!("verify_paid takes {DEPOSIT} cycles, the call carries {available}"));
    }
    Ok(())
}

/// Free: a query. Called as an update (an ingress message, or another
/// canister's call), it runs replicated and the verifier pays for it.
#[ic_cdk::query]
fn verify(checks: Vec<Check>) -> Vec<bool> {
    verify_all(&checks).unwrap_or_else(|e| ic_cdk::trap(e))
}

// The guard runs before the argument is decoded, so that a call without
// the deposit costs the verifier only the message fee. It rejects the
// call, and the IC refunds the cycles it carries.
// The refusal is counted: a reject, unlike a trap, keeps the writes.
fn deposit_attached() -> Result<(), String> {
    let r = deposit_check(ic_cdk::api::msg_cycles_available());
    if r.is_err() {
        count(Stats::count_refused);
    }
    r
}

/// `verify`, paid: the call must carry `DEPOSIT` cycles, and the verifier
/// keeps the `price` of the instructions spent so far (decoding the
/// argument included), at most what the call carries. The reply's
/// encoding comes after and is left to the margin, and so are the
/// counters' few thousand instructions. A trap (more than
/// `MAX_VERIFICATIONS`) refunds everything and counts nothing.
#[ic_cdk::update(guard = "deposit_attached")]
fn verify_paid(checks: Vec<Check>) -> Vec<bool> {
    let verdicts = verify_all(&checks).unwrap_or_else(|e| ic_cdk::trap(e));
    let kept = ic_cdk::api::msg_cycles_accept(price(ic_cdk::api::performance_counter(0)));
    let verifications = checks.iter().map(Check::cost).sum::<usize>() as u64;
    count(|s| s.count_call(checks.len() as u64, verifications, kept));
    verdicts
}

/// The counters of `verify_paid` (stats.rs).
#[ic_cdk::query]
fn stats() -> Stats {
    load_stats().unwrap_or_default()
}

// The counters in stable memory: None before the first install or upgrade
// of a version that keeps them.
fn load_stats() -> Option<Stats> {
    if ic_cdk::stable::stable_size() == 0 {
        return None;
    }
    let mut b = [0u8; stats::SIZE];
    ic_cdk::stable::stable_read(0, &mut b);
    Stats::from_bytes(&b)
}

// Changes the counters, starting them at the current time if there are
// none.
fn count(f: impl FnOnce(&mut Stats)) {
    let mut s = load_stats().unwrap_or_else(start);
    f(&mut s);
    save(0, &s.to_bytes());
}

fn start() -> Stats {
    Stats::new(ic_cdk::api::time())
}

fn save(offset: u64, bytes: &[u8]) {
    if ic_cdk::stable::stable_size() == 0 {
        ic_cdk::stable::stable_grow(1).unwrap_or_else(|e| ic_cdk::trap(format!("stable_grow: {e}")));
    }
    ic_cdk::stable::stable_write(offset, bytes);
}

// Counting starts at the install. An upgrade keeps the counters only if
// it comes straight from a version that keeps them (stats::handed_off);
// otherwise it starts them again, so that `since` begins a stretch in
// which every call was counted.
#[ic_cdk::init]
fn init() {
    save(0, &start().to_bytes());
}

#[ic_cdk::pre_upgrade]
fn pre_upgrade() {
    save(stats::HANDOFF_AT, &ic_cdk::api::canister_version().to_le_bytes());
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    let mut saved = [0u8; 8];
    if ic_cdk::stable::stable_size() > 0 {
        ic_cdk::stable::stable_read(stats::HANDOFF_AT, &mut saved);
    }
    let kept = load_stats()
        .filter(|_| stats::handed_off(u64::from_le_bytes(saved), ic_cdk::api::canister_version()));
    save(0, &kept.unwrap_or_else(start).to_bytes());
}

// An ingress message carries no cycles, so a `verify_paid` one is
// refused here, where refusing costs nothing; every other method takes
// ingress as before.
#[ic_cdk::inspect_message]
fn inspect_message() {
    if ic_cdk::api::msg_method_name() != "verify_paid" {
        ic_cdk::api::accept_message();
    }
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
    fn the_price_is_the_cost_plus_the_margin_rounded_up() {
        assert_eq!(price(0), 5_250_000);
        // 5,000,001 × 1.05 = 5,250,001.05.
        assert_eq!(price(1), 5_250_002);
        // One ECDSA check: 0.33M to decode and 1.90M to verify (README.md).
        assert_eq!(price(2_230_000), 7_591_500);
        // 2,500 ECDSA checks: 40.7M and 3.84B.
        assert_eq!(price(3_880_700_000), 4_079_985_000);
    }

    // The most instructions a call within the cap takes, with room: 1.7M
    // per verification (a multisig 2-of-3's 5.06M / 3, the dearest per
    // verification README.md measures in a call; a full call of ECDSA
    // takes 1.54M) and 100M to decode, 2.5 times what 2,500 ECDSA checks
    // take.
    const WORST_INSTRUCTIONS: u64 = MAX_VERIFICATIONS as u64 * 1_700_000 + 100_000_000;

    #[test]
    fn the_deposit_covers_any_call_within_the_cap() {
        assert!(price(WORST_INSTRUCTIONS) <= DEPOSIT, "{}", price(WORST_INSTRUCTIONS));
    }

    #[test]
    fn a_call_must_carry_the_deposit() {
        assert!(deposit_check(0).is_err());
        assert_eq!(deposit_check(DEPOSIT - 1), Err("verify_paid takes 5000000000 cycles, the call carries 4999999999".into()));
        assert_eq!(deposit_check(DEPOSIT), Ok(()));
        assert_eq!(deposit_check(10 * DEPOSIT), Ok(()));
    }

    #[test]
    fn the_cap_counts_multisig_keys() {
        let ms = Check::Multisig { keys: vec![vec![].into(); 20], sigs: vec![] };
        let n = MAX_VERIFICATIONS / 20;
        assert_eq!(verify_all(&vec![ms.clone(); n]).unwrap(), vec![true; n]);
        assert!(verify_all(&vec![ms; n + 1]).is_err());
    }
}
