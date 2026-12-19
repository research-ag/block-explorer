// Whether Gate checks headers at regtest's easy difficulty (HeaderChain's
// `easy`), for tests that mine their own branches. Only the tests' builds,
// out/gate-easy.wasm and out/gate-forcegc.wasm, are built with `true`
// (build.sh); every other build checks Bitcoin's own proof of work and
// retargets. Neither of those two may go on mainnet.
module {
  public let EASY = false;
};
