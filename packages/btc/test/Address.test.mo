// Tests for Address: Bitcoin Core's key_io vectors (fixtures/KeyIo.mo) on
// mainnet, testnet/signet and regtest, Esplora's scriptpubkey_address
// (fixtures/Scripts.mo), and the network prefixes.

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Address "../src/Address";
import Base58 "../src/Base58";
import Bytes "../src/Bytes";
import Header "../src/Header";
import K "fixtures/KeyIo";
import S "fixtures/Scripts";

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);

func network(n : K.Network) : Address.Network = switch (n) {
  case (#main) Address.MAINNET;
  case (#test) Address.TESTNET;
  case (#regtest) Address.REGTEST;
};

func script(n : Address.Network, a : Text) : Text = switch (Address.toScript(n, a)) {
  case (?s) hex(s);
  case null "null";
};

func address(n : Address.Network, s : Text) : Text = switch (Address.fromScript(n, unhex(s))) {
  case (?a) a;
  case null "null";
};

let NETWORKS = [Address.MAINNET, Address.TESTNET, Address.REGTEST];

let H20 = "751e76e8199196d454941c45d1b3a323f1433bd6";
let H32 = "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";

suite(
  "Address: Core's key_io vectors",
  func() {
    test(
      "valid addresses decode to their scripts and are re-encoded",
      func() {
        for ((n, a, s, caseFlip) in K.VALID.values()) {
          let net = network(n);
          expect.text(a # ": " # script(net, a)).equal(a # ": " # s);
          expect.text(address(net, s)).equal(a);
          // Bech32 addresses are valid in all uppercase too (the fixture's
          // are lowercase); Base58 ones aren't case-insensitive.
          let flipped = a.toUpper();
          expect.text(flipped # ": " # script(net, flipped)).equal(flipped # ": " # (if (caseFlip) s else "null"));
        };
      },
    );

    test(
      "an address is valid only on its own network",
      func() {
        // Testnet and regtest share their Base58 prefixes, not their hrp.
        for ((n, a, _, isBech32) in K.VALID.values()) {
          let own = network(n);
          for (other in NETWORKS.values()) {
            if (if (isBech32) other.hrp != own.hrp else other.pubkeyPrefix != own.pubkeyPrefix) {
              expect.text(a # " on " # other.hrp # ": " # script(other, a)).equal(a # " on " # other.hrp # ": null");
            };
          };
        };
      },
    );

    test(
      "invalid strings are invalid on every network",
      func() {
        for (a in K.INVALID.values()) {
          for (net in NETWORKS.values()) {
            expect.text(a # " on " # net.hrp # ": " # script(net, a)).equal(a # " on " # net.hrp # ": null");
          };
        };
      },
    );
  },
);

suite(
  "Address: Esplora",
  func() {
    test(
      "fromScript is blockstream.info's scriptpubkey_address, and back",
      func() {
        for (o in S.ESPLORA_OUTPUTS.values()) {
          switch (o.address) {
            case (?a) {
              expect.text(address(Address.MAINNET, o.script)).equal(a);
              expect.text(script(Address.MAINNET, a)).equal(o.script);
            };
            case null expect.text(o.esploraType # " " # address(Address.MAINNET, o.script)).equal(o.esploraType # " null");
          };
        };
      },
    );

    test(
      "scripts without an address",
      func() {
        for (
          s in [
            "", // empty
            "0015" # H20 # "00", // witness v0, 21 bytes
            "5101ff", // 1-byte program: not a witness program
            "2102" # H32 # "ac", // P2PK
            "4104" # H32 # H32 # "ac", // P2PK, uncompressed
            "5121" # "02" # H32 # "51ae", // bare multisig
            "51", // OP_TRUE
            "6a" # "04deadbeef", // OP_RETURN
          ].values()
        ) {
          expect.text(s # ": " # address(Address.MAINNET, s)).equal(s # ": null");
        };
        // P2A: witness v1 with the 2-byte program 4e73.
        expect.text(address(Address.MAINNET, "51024e73")).equal("bc1pfeessrawgf");
      },
    );
  },
);

suite(
  "Address: networks and edge cases",
  func() {
    test(
      "the same scripts on each network",
      func() {
        let cases : [(Text, Text, Text, Text)] = [
          // script, mainnet, testnet, regtest
          ("76a914" # H20 # "88ac", "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"),
          ("a914" # H20 # "87", "3CNHUhP3uyB9EUtRLsmvFUmvGdjGdkTxJw", "2N3vVYSK5XRgVSGWy21PnsRmBUywSQNdCsf", "2N3vVYSK5XRgVSGWy21PnsRmBUywSQNdCsf"),
          ("0014" # H20, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"),
        ];
        for ((s, main, testnet, regtest) in cases.values()) {
          let want = [main, testnet, regtest];
          for (i in NETWORKS.keys()) {
            expect.text(address(NETWORKS[i], s)).equal(want[i]);
            expect.text(script(NETWORKS[i], want[i])).equal(s);
          };
        };
        // Bech32 addresses are bound to their hrp: "bcrt1…" starts with
        // "bc" but isn't a mainnet address.
        expect.text(script(Address.MAINNET, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")).equal("null");
        expect.text(script(Address.REGTEST, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")).equal("null");
        expect.text(script(Address.TESTNET, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")).equal("null");
      },
    );

    test(
      "case, length and payload rules",
      func() {
        // Uppercase Bech32 is accepted, mixed case isn't.
        expect.text(script(Address.MAINNET, "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")).equal("0014" # H20);
        expect.text(script(Address.MAINNET, "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")).equal("null");
        expect.text(script(Address.MAINNET, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3T4")).equal("null");
        // A Base58Check payload must be 21 bytes with a known version byte.
        let h = unhex(H20);
        for (
          (payload, want) in [
            (Bytes.concat(["\00", h]), "76a914" # H20 # "88ac"),
            (Bytes.concat(["\05", h]), "a914" # H20 # "87"),
            (Bytes.concat(["\01", h]), "null"), // unknown version byte
            (Bytes.concat(["\6f", h]), "null"), // testnet's
            (Bytes.concat(["\00", h, "\00"]), "null"), // 22 bytes
            (Bytes.slice(Bytes.concat(["\00", h]), 0, 20), "null"), // 20 bytes
          ].values()
        ) {
          expect.text(script(Address.MAINNET, Base58.encodeCheck(payload))).equal(want);
        };
        // Strings over 90 characters are rejected before decoding.
        let long = Array.tabulate<Nat8>(91, func _ = 0x31).toBlob();
        let ?t = long.decodeUtf8() else return;
        expect.text(script(Address.MAINNET, t)).equal("null");
        expect.text(script(Address.MAINNET, "")).equal("null");
      },
    );
  },
);
