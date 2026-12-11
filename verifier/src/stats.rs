//! The counters of `verify_paid`, which the query `stats` returns. They
//! live in the first 64 bytes of stable memory, so an upgrade keeps them;
//! the next 8 bytes hold the canister version `pre_upgrade` saw.
//!
//! An upgrade keeps them only if it comes straight from a version that
//! keeps them (`handed_off`). A version that doesn't count (the one before
//! the counters) may run in between, after a rollback by upgrade: it
//! answers and charges calls without counting them, so the counters start
//! again, and `since` begins a stretch in which every call was counted.
//!
//! Only `verify_paid` is counted. A query can't count: when it runs
//! replicated (`verify` called by another canister or by ingress), the IC
//! discards its memory writes and keeps only changes to its system state,
//! such as cycles. Nor is a call that traps counted (more than
//! `MAX_VERIFICATIONS`): the trap undoes its writes.

use candid::CandidType;
use serde::Deserialize;

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// When counting started, in nanoseconds since 1970: the install or
    /// upgrade that found no counters.
    pub since: u64,
    /// `verify_paid` calls answered.
    pub calls: u64,
    /// `verify_paid` calls refused for carrying less than the deposit.
    pub refused: u64,
    /// The checks of the answered calls.
    pub checks: u64,
    /// Their verifications, a multisig counting one per key
    /// (`Check::cost`): the signatures verified, or that could have been.
    pub verifications: u64,
    /// The cycles the verifier kept, the prices of the answered calls.
    pub cycles: u128,
}

/// The tag of this layout, so that zeroed stable memory reads as no
/// counters, and a later layout can tell itself apart.
const TAG: &[u8; 8] = b"VSTATS01";

/// The bytes the counters take at the start of stable memory.
pub const SIZE: usize = 64;

/// Where `pre_upgrade` saves the canister version, after the counters.
pub const HANDOFF_AT: u64 = SIZE as u64;

/// Whether an upgrade comes straight from a version that keeps the
/// counters: the IC bumps the canister version once between
/// `pre_upgrade` and `post_upgrade` (the replica's `upgrade.rs`), so the
/// version `post_upgrade` sees is the saved one plus one. A rollback and
/// the upgrade back are two installs; a skipped `pre_upgrade` leaves an
/// older version saved, or none (0).
pub fn handed_off(saved: u64, version: u64) -> bool {
    saved != 0 && saved.wrapping_add(1) == version
}

impl Stats {
    pub fn new(since: u64) -> Self {
        Stats { since, ..Default::default() }
    }

    /// An answered call: its checks, its verifications and the cycles kept.
    pub fn count_call(&mut self, checks: u64, verifications: u64, cycles: u128) {
        self.calls = self.calls.saturating_add(1);
        self.checks = self.checks.saturating_add(checks);
        self.verifications = self.verifications.saturating_add(verifications);
        self.cycles = self.cycles.saturating_add(cycles);
    }

    /// A call refused for too few cycles.
    pub fn count_refused(&mut self) {
        self.refused = self.refused.saturating_add(1);
    }

    /// The tag, then each field little-endian in the order declared.
    pub fn to_bytes(&self) -> [u8; SIZE] {
        let mut b = [0u8; SIZE];
        b[0..8].copy_from_slice(TAG);
        b[8..16].copy_from_slice(&self.since.to_le_bytes());
        b[16..24].copy_from_slice(&self.calls.to_le_bytes());
        b[24..32].copy_from_slice(&self.refused.to_le_bytes());
        b[32..40].copy_from_slice(&self.checks.to_le_bytes());
        b[40..48].copy_from_slice(&self.verifications.to_le_bytes());
        b[48..64].copy_from_slice(&self.cycles.to_le_bytes());
        b
    }

    /// The counters `to_bytes` wrote, or None without the tag.
    pub fn from_bytes(b: &[u8; SIZE]) -> Option<Self> {
        if &b[0..8] != TAG {
            return None;
        }
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Some(Stats {
            since: u64_at(8),
            calls: u64_at(16),
            refused: u64_at(24),
            checks: u64_at(32),
            verifications: u64_at(40),
            cycles: u128::from_le_bytes(b[48..64].try_into().unwrap()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut s = Stats::new(1_796_990_000_000_000_000);
        s.count_call(3, 5, 12_345_678);
        s.count_call(1, 1, u128::from(u64::MAX) + 7);
        s.count_refused();
        assert_eq!(
            s,
            Stats {
                since: 1_796_990_000_000_000_000,
                calls: 2,
                refused: 1,
                checks: 4,
                verifications: 6,
                cycles: 12_345_678 + u128::from(u64::MAX) + 7,
            }
        );
        assert_eq!(Stats::from_bytes(&s.to_bytes()), Some(s));
    }

    #[test]
    fn zeroed_stable_memory_holds_no_counters() {
        assert_eq!(Stats::from_bytes(&[0; SIZE]), None);
        let mut b = Stats::new(1).to_bytes();
        b[7] = b'2';
        assert_eq!(Stats::from_bytes(&b), None);
    }

    #[test]
    fn only_a_straight_upgrade_keeps_the_counters() {
        assert!(handed_off(7, 8));
        // Rolled back to a version that doesn't count, and upgraded back.
        assert!(!handed_off(7, 9));
        assert!(!handed_off(7, 7));
        // No pre_upgrade has run: the first upgrade to this version.
        assert!(!handed_off(0, 1));
    }

    #[test]
    fn the_counters_saturate() {
        let mut s = Stats { calls: u64::MAX, cycles: u128::MAX, ..Default::default() };
        s.count_call(1, 1, 1);
        assert_eq!((s.calls, s.cycles, s.checks), (u64::MAX, u128::MAX, 1));
    }
}
