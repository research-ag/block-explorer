//! The checks and their verification, with C libsecp256k1 (the `secp256k1`
//! crate). Each kind is verified as Bitcoin Core verifies it, so that a
//! check passes here iff it passes in Core and in bitcoin-primitives'
//! Motoko verifier (`Check.verify`). One exception: a Schnorr check whose
//! signature hash isn't 32 bytes fails here, as in Core, while
//! `Check.verify` takes BIP340's message of any size.

use candid::{CandidType, Deserialize};
use secp256k1::{Message, Parity, PublicKey, Scalar, XOnlyPublicKey, ecdsa, schnorr};
use serde_bytes::ByteBuf;

/// One signature of a legacy CHECKMULTISIG, with its own signature hash.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub sighash: ByteBuf,
    pub sig: ByteBuf,
}

/// A signature check as the explorer's interpreter collects it
/// (bitcoin-primitives' `Check.Check`).
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Check {
    #[serde(rename = "ecdsa")]
    Ecdsa { key: ByteBuf, sighash: ByteBuf, sig: ByteBuf },
    #[serde(rename = "schnorr")]
    Schnorr { key: ByteBuf, sighash: ByteBuf, sig: ByteBuf },
    #[serde(rename = "multisig")]
    Multisig { keys: Vec<ByteBuf>, sigs: Vec<Signed> },
    #[serde(rename = "taptweak")]
    Taptweak { internal: ByteBuf, tweak: ByteBuf, output: ByteBuf, odd: bool },
}

impl Check {
    /// The verifications it may take: one per key for a multisig.
    pub fn cost(&self) -> usize {
        match self {
            Check::Multisig { keys, .. } => keys.len(),
            _ => 1,
        }
    }

    pub fn verify(&self) -> bool {
        match self {
            Check::Ecdsa { key, sighash, sig } => verify_ecdsa(key, sighash, sig),
            // A BIP341 signature hash is 32 bytes, and Core's
            // `XOnlyPubKey::VerifySchnorr` takes a `uint256`: any other
            // length fails, though BIP340 itself takes any message.
            Check::Schnorr { key, sighash, sig } => sighash.len() == 32 && verify_schnorr(key, sighash, sig),
            Check::Multisig { keys, sigs } => match_in_order(keys, sigs),
            Check::Taptweak { internal, tweak, output, odd } => check_tap_tweak(internal, tweak, output, *odd),
        }
    }
}

/// The longest ECDSA signature that verifies: no script can pass a longer
/// one, since a push or a witness item holds at most 520 bytes (Core's
/// `MAX_SCRIPT_ELEMENT_SIZE`), the hash-type byte included. The bound
/// keeps the work per verification constant whatever the input
/// (bitcoin-primitives' `Secp256k1.MAX_SIG_SIZE`).
pub const MAX_SIG_SIZE: usize = 519;

/// Core's `CPubKey::Verify(hash, sig)`: the key parsed as
/// `secp256k1_ec_pubkey_parse` takes it (33 bytes 02/03, 65 bytes
/// 04/06/07), the signature parsed laxly (`ecdsa_signature_parse_der_lax`)
/// and normalized to low S.
pub fn verify_ecdsa(key: &[u8], sighash: &[u8], sig: &[u8]) -> bool {
    verify_parsed(key, &parse_ecdsa(sighash, sig))
}

/// A signature hash and an ECDSA signature, parsed; None if either can't
/// verify.
type Parsed = Option<([u8; 32], ecdsa::Signature)>;

fn parse_ecdsa(sighash: &[u8], sig: &[u8]) -> Parsed {
    if sig.len() > MAX_SIG_SIZE {
        return None;
    }
    let digest = <[u8; 32]>::try_from(sighash).ok()?;
    // r or s at least N: Core substitutes the all-zero signature, which
    // fails; here the parse fails.
    let mut s = ecdsa::Signature::from_compact(&parse_der_lax(sig)?).ok()?;
    s.normalize_s();
    Some((digest, s))
}

fn verify_parsed(key: &[u8], parsed: &Parsed) -> bool {
    let Some((digest, s)) = parsed else { return false };
    let Ok(pk) = PublicKey::from_slice(key) else { return false };
    ecdsa::verify(s, Message::from_digest(*digest), &pk).is_ok()
}

/// BIP340's Verify, for a message of any length (its test vectors have
/// messages of 0, 1, 17 and 100 bytes). As a check, `Check::verify` takes
/// only a 32-byte signature hash, as Core's `XOnlyPubKey::VerifySchnorr`.
pub fn verify_schnorr(key: &[u8], sighash: &[u8], sig: &[u8]) -> bool {
    let Some(pk) = xonly(key) else { return false };
    let Ok(s) = <[u8; 64]>::try_from(sig) else { return false };
    schnorr::verify(&schnorr::Signature::from_byte_array(s), sighash, &pk).is_ok()
}

/// Core's CHECKMULTISIG loop: signature i against key k; on a match both
/// advance, otherwise only the key; it fails when more signatures remain
/// than keys. Each signature is parsed once, however many keys it meets.
pub fn match_in_order(keys: &[ByteBuf], sigs: &[Signed]) -> bool {
    let (n, m) = (keys.len(), sigs.len());
    let (mut ikey, mut isig) = (0, 0);
    let mut parsed: Option<Parsed> = None; // signature isig, once parsed
    while isig < m {
        if m - isig > n - ikey {
            return false;
        }
        let p = parsed.get_or_insert_with(|| parse_ecdsa(&sigs[isig].sighash, &sigs[isig].sig));
        if verify_parsed(&keys[ikey], p) {
            isig += 1;
            parsed = None;
        }
        ikey += 1;
    }
    true
}

/// BIP341's commitment, as Core's `XOnlyPubKey::CheckTapTweak` with the
/// tweak already computed: libsecp256k1's `xonly_pubkey_tweak_add_check`.
/// An `output` that isn't a valid x coordinate can't equal x(Q), so its
/// parse failing is the same answer.
pub fn check_tap_tweak(internal: &[u8], tweak: &[u8], output: &[u8], odd: bool) -> bool {
    let Some(p) = xonly(internal) else { return false };
    let Some(q) = xonly(output) else { return false };
    let Ok(t) = <[u8; 32]>::try_from(tweak) else { return false };
    let Ok(t) = Scalar::from_be_bytes(t) else { return false };
    p.tweak_add_check(&q, if odd { Parity::Odd } else { Parity::Even }, t)
}

// A 32-byte x coordinate on the curve.
fn xonly(b: &[u8]) -> Option<XOnlyPublicKey> {
    XOnlyPublicKey::from_byte_array(<[u8; 32]>::try_from(b).ok()?).ok()
}

/// Bitcoin Core's `ecdsa_signature_parse_der_lax` (pubkey.cpp): R and S
/// as 32 bytes each, or None where Core's returns 0. Values longer than 32
/// bytes (after leading zeros) give all zeros, as Core's overflow does.
pub fn parse_der_lax(input: &[u8]) -> Option<[u8; 64]> {
    let len = input.len();
    let mut pos = 0;
    let mut out = [0u8; 64];

    // Sequence tag and length (skipped).
    if pos == len || input[pos] != 0x30 {
        return None;
    }
    pos += 1;
    if pos == len {
        return None;
    }
    let mut lenbyte = input[pos] as usize;
    pos += 1;
    if lenbyte & 0x80 != 0 {
        lenbyte -= 0x80;
        if lenbyte > len - pos {
            return None;
        }
        pos += lenbyte;
    }

    let (rpos, rlen) = integer(input, &mut pos)?;
    let (spos, slen) = integer(input, &mut pos)?;

    let mut overflow = false;
    for (start, n, at) in [(rpos, rlen, 0), (spos, slen, 32)] {
        let (mut start, mut n) = (start, n);
        while n > 0 && input[start] == 0 {
            start += 1;
            n -= 1;
        }
        if n > 32 {
            overflow = true;
        } else {
            out[at + 32 - n..at + 32].copy_from_slice(&input[start..start + n]);
        }
    }
    if overflow {
        out = [0u8; 64];
    }
    Some(out)
}

// An INTEGER's tag and length at `pos`: its value's start and length, with
// `pos` moved past the value. Core ignores whatever follows S.
fn integer(input: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    let len = input.len();
    if *pos == len || input[*pos] != 0x02 {
        return None;
    }
    *pos += 1;
    if *pos == len {
        return None;
    }
    let mut lenbyte = input[*pos] as usize;
    *pos += 1;
    let vlen;
    if lenbyte & 0x80 != 0 {
        lenbyte -= 0x80;
        if lenbyte > len - *pos {
            return None;
        }
        while lenbyte > 0 && input[*pos] == 0 {
            *pos += 1;
            lenbyte -= 1;
        }
        if lenbyte >= 4 {
            return None;
        }
        let mut v = 0usize;
        while lenbyte > 0 {
            v = (v << 8) + input[*pos] as usize;
            *pos += 1;
            lenbyte -= 1;
        }
        vlen = v;
    } else {
        vlen = lenbyte;
    }
    if vlen > len - *pos {
        return None;
    }
    let start = *pos;
    *pos += vlen;
    Some((start, vlen))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn der_lax_like_core() {
        // Minimal: R = 1, S = 1.
        assert_eq!(parse_der_lax(&unhex("3006020101020101")).map(|s| (s[31], s[63])), Some((1, 1)));
        // Excess padding and long-form lengths are accepted.
        let padded = parse_der_lax(&unhex("30080202000102020001")).unwrap();
        assert_eq!((padded[31], padded[63]), (1, 1));
        let long = parse_der_lax(&unhex("3081060281010102810101")).unwrap();
        assert_eq!((long[31], long[63]), (1, 1));
        // The sequence length is ignored, and so are bytes after S.
        assert!(parse_der_lax(&unhex("3000020101020101ffff")).is_some());
        // 33 bytes of R without leading zero: overflow, all zeros.
        let mut big = vec![0x30, 0x26, 0x02, 0x21];
        big.extend(std::iter::repeat_n(0xff, 33));
        big.extend([0x02, 0x01, 0x01]);
        assert_eq!(parse_der_lax(&big), Some([0u8; 64]));
        // Wrong tags, truncation, empty.
        assert_eq!(parse_der_lax(&[]), None);
        assert_eq!(parse_der_lax(&unhex("3106020101020101")), None);
        assert_eq!(parse_der_lax(&unhex("3006030101020101")), None);
        assert_eq!(parse_der_lax(&unhex("30060201010201")), None);
        assert_eq!(parse_der_lax(&unhex("3006020101020201")), None);
        // Zero bytes in a long-form length are skipped; four or more
        // remaining length bytes are rejected.
        assert!(parse_der_lax(&unhex("300c0284000000010102810101")).is_some());
        assert_eq!(parse_der_lax(&unhex("3006028401000000")), None);
    }

    #[test]
    fn bip340_vectors() {
        let csv = include_str!("../tests/data/bip340-test-vectors.csv");
        let mut n = 0;
        for line in csv.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            let (key, msg, sig, ok) = (unhex(f[2]), unhex(f[4]), unhex(f[5]), f[6] == "TRUE");
            assert_eq!(verify_schnorr(&key, &msg, &sig), ok, "BIP340 vector {}", f[0]);
            n += 1;
        }
        assert_eq!(n, 19);
    }

    #[test]
    fn schnorr_check_needs_a_32_byte_sighash() {
        // Every valid BIP340 vector verifies, but as a check only those
        // whose message is 32 bytes: a signature hash's size.
        let csv = include_str!("../tests/data/bip340-test-vectors.csv");
        let mut lengths = vec![];
        for line in csv.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            if f[6] != "TRUE" {
                continue;
            }
            let (key, msg, sig) = (unhex(f[2]), unhex(f[4]), unhex(f[5]));
            assert!(verify_schnorr(&key, &msg, &sig), "BIP340 vector {}", f[0]);
            lengths.push(msg.len());
            let check = Check::Schnorr { key: ByteBuf::from(key), sighash: ByteBuf::from(msg.clone()), sig: ByteBuf::from(sig) };
            assert_eq!(check.verify(), msg.len() == 32, "BIP340 vector {}", f[0]);
        }
        lengths.sort();
        assert_eq!(lengths, [0, 1, 17, 32, 32, 32, 32, 32, 100]);
    }

    #[test]
    fn multisig_order_and_counts() {
        // A passing ECDSA check from the cross-check corpus (Core's
        // vectors), used as a 1-of-n.
        let corpus = include_str!("../tests/data/checks-core.txt");
        let line = corpus.lines().find(|l| l.starts_with("ecdsa ") && l.ends_with(" 1")).unwrap();
        let f: Vec<&str> = line.split(' ').collect();
        let (key, sighash, sig) = (ByteBuf::from(unhex(f[1])), unhex(f[2]), unhex(f[3]));
        assert!(verify_ecdsa(&key, &sighash, &sig));
        // 2G, compressed: not the signature's key.
        let other = ByteBuf::from(unhex("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"));
        assert_ne!(other, key);
        let good = Signed { sighash: ByteBuf::from(sighash.clone()), sig: ByteBuf::from(sig.clone()) };
        let empty = Signed { sighash: ByteBuf::new(), sig: ByteBuf::new() };
        assert!(match_in_order(&[other.clone(), key.clone()], std::slice::from_ref(&good)));
        assert!(match_in_order(&[key.clone(), other.clone()], std::slice::from_ref(&good)));
        // Two signatures for one key: the key is used once.
        assert!(!match_in_order(&[key.clone(), other.clone()], &[good.clone(), good.clone()]));
        // An empty signature matches nothing.
        assert!(!match_in_order(&[key.clone(), other.clone()], &[good.clone(), empty]));
        // Zero signatures pass; more signatures than keys fail.
        assert!(match_in_order(std::slice::from_ref(&key), &[]));
        assert!(!match_in_order(&[], std::slice::from_ref(&good)));
        // A signature that fails uses up its key.
        let s2 = good.clone();
        assert!(!match_in_order(&[key.clone(), other.clone()], &[Signed { sighash: ByteBuf::from(vec![0u8; 32]), sig: s2.sig.clone() }, good]));
    }

    #[test]
    fn high_s_is_normalized() {
        let corpus = include_str!("../tests/data/checks-core.txt");
        let line = corpus.lines().find(|l| l.starts_with("ecdsa ") && l.ends_with(" 1")).unwrap();
        let f: Vec<&str> = line.split(' ').collect();
        let (key, sighash, sig) = (unhex(f[1]), unhex(f[2]), unhex(f[3]));
        let compact = parse_der_lax(&sig).unwrap();
        let mut s = ecdsa::Signature::from_compact(&compact).unwrap();
        s.normalize_s();
        // Negate S: n - s, DER-encoded.
        let n = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let low = &s.serialize_compact()[32..];
        let mut high = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = n[i] as i16 - low[i] as i16 - borrow;
            high[i] = d.rem_euclid(256) as u8;
            borrow = if d < 0 { 1 } else { 0 };
        }
        let r = &s.serialize_compact()[..32];
        let der = |v: &[u8]| -> Vec<u8> {
            let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
            if v[0] & 0x80 != 0 {
                v.insert(0, 0);
            }
            let mut out = vec![0x02, v.len() as u8];
            out.extend(v);
            out
        };
        let (dr, ds) = (der(r), der(&high));
        let mut high_sig = vec![0x30, (dr.len() + ds.len()) as u8];
        high_sig.extend(dr);
        high_sig.extend(ds);
        assert!(verify_ecdsa(&key, &sighash, &high_sig));
    }

    #[test]
    fn bad_sizes_fail() {
        assert!(!verify_ecdsa(&[], &[0; 32], &[]));
        assert!(!verify_schnorr(&[0; 31], &[0; 32], &[0; 64]));
        assert!(!check_tap_tweak(&[0; 32], &[0; 31], &[0; 32], false));
        // A tweak of at least N fails.
        let g = unhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        assert!(!check_tap_tweak(&g, &[0xff; 32], &g, false));
    }

    #[test]
    fn long_signatures_fail() {
        // Core's lax parser ignores what follows S, so padding keeps a
        // signature valid, up to the 519 bytes a push can hold.
        let corpus = include_str!("../tests/data/checks-core.txt");
        let line = corpus.lines().find(|l| l.starts_with("ecdsa ") && l.ends_with(" 1")).unwrap();
        let f: Vec<&str> = line.split(' ').collect();
        let (key, sighash, sig) = (ByteBuf::from(unhex(f[1])), unhex(f[2]), unhex(f[3]));
        let mut padded = sig.clone();
        padded.resize(MAX_SIG_SIZE, 0);
        assert!(verify_ecdsa(&key, &sighash, &padded));
        padded.push(0);
        assert!(!verify_ecdsa(&key, &sighash, &padded));
        // In a multisig unit too, before and after the matching key.
        let other = ByteBuf::from(unhex("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"));
        let s = |sig: &[u8]| Signed { sighash: ByteBuf::from(sighash.clone()), sig: ByteBuf::from(sig.to_vec()) };
        assert!(match_in_order(&[other.clone(), key.clone()], &[s(&padded[..MAX_SIG_SIZE])]));
        assert!(!match_in_order(&[other, key], &[s(&padded)]));
    }
}
