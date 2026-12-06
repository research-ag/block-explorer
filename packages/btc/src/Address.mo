// Addresses <-> output scripts: Base58Check for P2PKH and P2SH, Bech32 for
// witness version 0 and Bech32m for versions 1 to 16. The network's
// prefixes are a parameter. Pure: no state.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Base58 "Base58";
import Bech32 "Bech32";
import Bytes "Bytes";
import Script "Script";

module {

  // A network's address prefixes (Core's chainparams: `base58Prefixes`
  // PUBKEY_ADDRESS and SCRIPT_ADDRESS, and `bech32_hrp`).
  public type Network = {
    pubkeyPrefix : Nat8; // version byte of P2PKH addresses
    scriptPrefix : Nat8; // version byte of P2SH addresses
    hrp : Text; // human-readable part of segwit addresses, lowercase
  };

  public let MAINNET : Network = { pubkeyPrefix = 0x00; scriptPrefix = 0x05; hrp = "bc" };

  // Testnet3, testnet4 and signet share these.
  public let TESTNET : Network = { pubkeyPrefix = 0x6f; scriptPrefix = 0xc4; hrp = "tb" };

  public let REGTEST : Network = { pubkeyPrefix = 0x6f; scriptPrefix = 0xc4; hrp = "bcrt" };

  // The address of an output script, as Esplora's `scriptpubkey_address`
  // (rust-bitcoin's `Address::from_script`): P2PKH, P2SH, and witness
  // programs (version 0 only with 20 or 32 bytes). Null for every other
  // script, P2PK and bare multisig included. Bech32 output is lowercase.
  public func fromScript(network : Network, script : Blob) : ?Text {
    if (Script.isP2pkh(script)) {
      return ?Base58.encodeCheck(Bytes.concat([[network.pubkeyPrefix].toBlob(), Bytes.slice(script, 3, 20)]));
    };
    if (Script.isP2sh(script)) {
      return ?Base58.encodeCheck(Bytes.concat([[network.scriptPrefix].toBlob(), Bytes.slice(script, 2, 20)]));
    };
    let ?(version, program) = Script.witnessProgram(script) else return null;
    if (version == 0 and program.size() != 20 and program.size() != 32) return null;
    ?Bech32.encodeSegwit(network.hrp, version, program);
  };

  // The output script of an address on `network`, or null if it isn't
  // one (Core's `DecodeDestination`):
  //   - a string that starts with the network's hrp, in either case, is
  //     read as Bech32/Bech32m (`Bech32.decodeSegwit`), all others as
  //     Base58Check;
  //   - a Base58Check payload must be 21 bytes, the network's P2PKH or
  //     P2SH version byte and a 20-byte hash.
  // Bech32 strings may be all uppercase, not mixed. Strings longer than 90
  // characters are rejected before decoding.
  public func toScript(network : Network, address : Text) : ?Blob {
    let s = address.encodeUtf8();
    let n = s.size();
    if (n > Bech32.MAX_LENGTH) return null;
    let h = network.hrp.encodeUtf8();
    var isBech32 = n >= h.size();
    var i = 0;
    while (isBech32 and i < h.size()) {
      let c = s[i];
      let l = if (c >= 0x41 and c <= 0x5a) c + 0x20 else c;
      if (l != h[i]) isBech32 := false;
      i += 1;
    };
    if (isBech32) {
      let ?(version, program) = Bech32.decodeSegwit(network.hrp, address) else return null;
      return ?Script.witness(version, program);
    };
    let ?payload = Base58.decodeCheck(address) else return null;
    if (payload.size() != 21) return null;
    let hash = Bytes.slice(payload, 1, 20);
    if (payload[0] == network.pubkeyPrefix) return ?Script.p2pkh(hash);
    if (payload[0] == network.scriptPrefix) return ?Script.p2sh(hash);
    null;
  };

};
