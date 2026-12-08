// The frontend's Bitcoin encodings (frontend/bitcoin.js) against published
// test vectors: FIPS 180-2's SHA-256 examples, Bitcoin Core's Base58 vectors
// (src/test/data/base58_encode_decode.json), BIP 173's and BIP 350's
// addresses, and mainnet scripts of each type.
//
//   node test/frontend/bitcoin.test.mjs

import assert from "node:assert/strict";
import {
  addressToScript,
  base58CheckDecode,
  base58CheckEncode,
  base58Decode,
  base58Encode,
  classifyScript,
  fromHex,
  hashToHex,
  hexToHash,
  segwitDecode,
  segwitEncode,
  sha256,
  toHex,
} from "../../frontend/bitcoin.js";

let passed = 0;
function test(name, f) {
  f();
  passed += 1;
  console.log("ok  " + name);
}

const ascii = (s) => new TextEncoder().encode(s);

test("sha256: FIPS 180-2 examples and the padding's edges", () => {
  assert.equal(toHex(sha256(ascii(""))), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(toHex(sha256(ascii("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(
    toHex(sha256(ascii("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  );
  assert.equal(toHex(sha256(new Uint8Array(1_000_000).fill(0x61))), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  // Genesis: the double SHA-256 of its header is its hash.
  const header = fromHex(
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
  );
  assert.equal(hashToHex(sha256(sha256(header))), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
});

test("base58: Bitcoin Core's vectors, both ways", () => {
  const vectors = [
    ["", ""],
    ["61", "2g"],
    ["626262", "a3gV"],
    ["636363", "aPEr"],
    ["73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"],
    ["00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"],
    ["516b6fcd0f", "ABnLTmg"],
    ["bf4f89001e670274dd", "3SEo3LWLoPntC"],
    ["572e4794", "3EFU7m"],
    ["ecac89cad93923c02321", "EJDM8drfXA6uyA"],
    ["10c8511e", "Rt5zm"],
    ["00000000000000000000", "1111111111"],
  ];
  for (const [hex, text] of vectors) {
    assert.equal(base58Encode(fromHex(hex)), text);
    assert.equal(toHex(base58Decode(text)), hex);
  }
  assert.equal(base58Decode("0OIl"), null);
});

test("base58check: an address's checksum", () => {
  const payload = fromHex("0062e907b15cbf27d5425399ebf6f0fb50ebb88f18");
  assert.equal(base58CheckEncode(payload), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(toHex(base58CheckDecode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")), toHex(payload));
  assert.equal(base58CheckDecode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), null);
});

test("bech32 and bech32m: BIP 173's and BIP 350's valid addresses", () => {
  const valid = [
    ["BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"],
    ["bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"],
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"],
    ["BC1SW50QGDZ25J", "6002751e"],
    ["bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"],
  ];
  for (const [address, scriptHex] of valid) {
    const r = segwitDecode("bc", address);
    assert.ok(r, address);
    const script = fromHex(scriptHex);
    assert.equal(r.version, script[0] === 0 ? 0 : script[0] - 0x50);
    assert.equal(toHex(r.program), toHex(script.subarray(2)));
    assert.equal(segwitEncode("bc", r.version, r.program), address.toLowerCase());
    const a = addressToScript(address);
    assert.equal(toHex(a.script), scriptHex);
  }
});

test("bech32 and bech32m: BIP 350's invalid addresses", () => {
  const invalid = [
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", // v1 with a Bech32 checksum
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // v16 with a Bech32 checksum
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", // v0 with a Bech32m checksum
    "bc130xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq7zws8x", // version 17
    "bc1pw5dgrnzv", // a 1-byte program
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", // 41 bytes
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", // v0 of 16 bytes
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", // mixed case
    "bc1gmk9yu", // empty data
  ];
  for (const address of invalid) {
    assert.equal(segwitDecode("bc", address), null, address);
    assert.ok(addressToScript(address).error, address);
  }
});

test("addresses: a string longer than any Base58Check address isn't decoded", () => {
  // 35 characters is the longest a 25-byte payload takes: one of them
  // still gets the checksum's answer; one more, the length's, at once.
  assert.match(addressToScript("1".repeat(35)).error, /valid checksum/);
  assert.match(addressToScript("1".repeat(36)).error, /at most 35 characters/);
  // The length's answer, not the decoder's: a million characters aren't
  // decoded at all.
  assert.match(addressToScript("z".repeat(1_000_000)).error, /at most 35 characters/);
});

test("bech32: a non-ASCII character isn't read as the ASCII one it lowercases to", () => {
  const upper = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
  assert.ok(segwitDecode("bc", upper));
  const kelvin = upper.replace("K", "\u212a"); // KELVIN SIGN; its toLowerCase() is "k"
  assert.equal(kelvin.toLowerCase(), upper.toLowerCase());
  assert.equal(segwitDecode("bc", kelvin), null);
  assert.ok(addressToScript(kelvin).error);
});

test("OP_RETURN: data that isn't pushes only says why", () => {
  assert.equal(classifyScript(fromHex("6a76")).detail, "data not decoded: an opcode that isn't a push (0x76)");
  assert.equal(classifyScript(fromHex("6a02ff")).detail, "data not decoded: a push past the script's end");
  assert.equal(classifyScript(fromHex("6a0b68656c6c6f20776f726c64")).detail, "hello world");
});

test("scripts: each type's name and address", () => {
  const cases = [
    // Genesis's output, P2PK: no address.
    [
      "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac",
      "p2pk",
      null,
    ],
    ["76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac", "p2pkh", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"],
    ["a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87", "p2sh", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"],
    ["0014751e76e8199196d454941c45d1b3a323f1433bd6", "v0_p2wpkh", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"],
    [
      "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
      "v0_p2wsh",
      "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    ],
    [
      "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "v1_p2tr",
      "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    ],
    ["51024e73", "anchor", "bc1pfeessrawgf"],
    ["6002751e", "witness_v16", "bc1sw50qgdz25j"],
    ["6a0b68656c6c6f20776f726c64", "op_return", null],
    ["", "empty", null],
    [
      "5121022afc20bf379bc96a2f4e9e63ffceb8652b2b6a097f63fbee6ecec2a49a48010e2103a767c7221e9f15f870f1ad9311f5ab937d79fcaeee15bb2c722bca515581b4c052ae",
      "multisig",
      null,
    ],
    ["0010751e76e8199196d454941c45d1b3a323", "nonstandard", null],
    ["ac", "nonstandard", null],
  ];
  for (const [hex, type, address] of cases) {
    const c = classifyScript(fromHex(hex));
    assert.equal(c.type, type, hex);
    assert.equal(c.address, address, hex);
    if (address) assert.equal(toHex(addressToScript(address).script), hex);
  }
  assert.equal(classifyScript(fromHex("6a0b68656c6c6f20776f726c64")).detail, "hello world");
  assert.equal(classifyScript(fromHex("5121022afc20bf379bc96a2f4e9e63ffceb8652b2b6a097f63fbee6ecec2a49a48010e2103a767c7221e9f15f870f1ad9311f5ab937d79fcaeee15bb2c722bca515581b4c052ae")).name, "bare multisig 1-of-2");
});

test("addresses: what isn't a mainnet one", () => {
  assert.match(addressToScript("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").error, /testnet/);
  assert.match(addressToScript("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn").error, /testnet/);
  assert.match(addressToScript("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").error, /checksum/);
  assert.match(addressToScript("hello").error, /not a mainnet address/);
});

test("hashes: displayed reversed", () => {
  const internal = hexToHash("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
  assert.equal(internal[0], 0x6f);
  assert.equal(hashToHex(internal), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
  assert.equal(hexToHash("00"), null);
});

console.log(passed + " tests passed");
