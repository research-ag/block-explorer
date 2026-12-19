// Whether Gate checks headers at regtest's easy difficulty (HeaderChain's
// `easy`), for tests that mine their own branches. Only out/gate-easy.wasm
// is built with `true` (build.sh); every other build checks Bitcoin's own
// proof of work and retargets.
module {
  public let EASY = false;
};
