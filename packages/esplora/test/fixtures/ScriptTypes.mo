// Output scripts with blockstream.info's `scriptpubkey_type`: the script
// and type of each of bitcoin-primitives' ESPLORA_OUTPUTS (its
// test/fixtures/Scripts.mo, also in test/fixtures/ here: the outputs of its transactions and of the outputs they
// spend, at most three per type, mainnet, fetched 2026-12-06). Copied
// from there; do not edit by hand.

module {

  public let ESPLORA_OUTPUTS : [(Text, Text)] = [
    ("00146e20dfddae7c9a3bde8a0e21aa631644394efb0c", "v0_p2wpkh"),
    ("001453fc77b67d4cd25db14bb90efbbb674187e72dda", "v0_p2wpkh"),
    ("0014d2516afaa09fad692b4d6ba0d2816499bc0c75e1", "v0_p2wpkh"),
    ("51024e73", "unknown"),
    ("6a5d0414011400", "op_return"),
    ("512042da1941ff8fe95fe9fe524bbb974a4567ca0e8f78d22832255b8dfeff3290e5", "v1_p2tr"),
    ("5120110cbd87d67ff0476d80b8cf4315f5ed6fe2051c5f3e8fda9a8186a3c47db3c9", "v1_p2tr"),
    ("002000ababf461237bcb1fe817e24a1367210534627053cd8ff4e6d7ac10a96612bc", "v0_p2wsh"),
    ("76a91438eb24ffe9ef54fab21cc2467c1084bf4213d24c88ac", "p2pkh"),
    ("a9144af5209577daa7215711f2a393461cba818d8b2987", "p2sh"),
    ("a91457bbe41614774a000122704750143a3de9063af987", "p2sh"),
    ("5120481dc3255e449f83f4991d28b4794f484477b55208c7cfafe3f8b3d5a8031760", "v1_p2tr"),
    ("76a914fb37342f6275b13936799def06f2eb4c0f20151588ac", "p2pkh"),
    ("6a27737973c247ca537630c8f8341c67965842a448796ff567e496700da8133f7dd2d4e469ac2f1f00", "op_return"),
    ("6a124558534154011508000113021b1a1f120013", "op_return"),
    ("0020a66576fe59172be529f888c1057ba0a7df04f5d8612e0ef5bde79090e7872761", "v0_p2wsh"),
    ("a9144913b5ec0b8a03049620c8521105d0d750aebb9d87", "p2sh"),
    ("4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac", "p2pk"),
    ("514104cc71eb30d653c0c3163990c47b976f3fb3f37cccdcbedb169a1dfef58bbfbfaff7d8a473e7e2e6d317b87bafe8bde97e3cf8f065dec022b51d11fcdd0d348ac4410461cbdcc5409fb4b4d42b51d33381354d80e550078cb532a34bfa2fcfdeb7d76519aecc62770f5b0e4ef8551946d8a540911abe3e7854a26f39f58b25c15342af52ae", "unknown"),
    ("76a914c812a297b8e0e778d7a22bb2cd6d23c3e789472b88ac", "p2pkh"),
    ("0020044a06f2a0112d6b6420707b796fbef4e023b7276947ab46f65455581f760758", "v0_p2wsh"),
    ("4104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac", "p2pk"),
    ("410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac", "p2pk"),
  ];

};
