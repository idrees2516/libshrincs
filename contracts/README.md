# SHRINCS on Ethereum

`StatefulVerifier.sol` verifies one stateful SHRINCS signature on chain,
with the SHA-256 precompile (0x02) doing every hash. It is the stateful
lane's own algorithm -- the message digest, the ground counter whose
nibble sum must be the scheme constant, the 32 WOTS chains, the leaf and
the authentication path -- computed by the same rules `fpga/py/model.py`
states and `fpga/rtl/sf_lane.v` runs, so a signature the lanes accept is
a signature the contract accepts.

Everything about it is in the source's comment: the message is fixed at
32 bytes with an empty context (as in the lanes this repository
verifies with); the public key is the triple `pkSeed`, `sfRoot`,
`slRoot` (`slRoot` takes part only in the message digest); the contract
is a pure `view` function of its inputs, with no storage.

## Test

The vectors in `test/vectors.json` were made by `gen_vectors.py` from
the model: valid signatures at leaf depths 1 to 8, an out-of-range leaf
index, a forged chain value, an off-by-one grinding counter, a wrong
public key root, and a path one entry short. `js/verify.test.mjs`
compiles the contract with solc (`viaIR`, optimizer at 10,000 runs) and
runs every case against the contract's runtime code on a real EVM
(`@ethereumjs/vm`), comparing the verdict with the model's:

```
cd contracts/js
npm install
node verify.test.mjs
```

## Gas, measured on the EVM

| case | execution gas | as a transaction |
|:--|:--|:--|
| valid, leaf depth 1 | 302,627 | 336,707 |
| valid, leaf depth 8 | 312,286 | 348,618 |
| forgery (a chain value) | 301,833 | 336,245 |
| refused at the grinding check | 16,070 | 50,482 |
| malformed (the path's length) | 1,106 | 36,146 |

"Execution gas" is the EVM's charge for running the contract; "as a
transaction" adds the intrinsic cost (21,000 plus the calldata, about
576 bytes mostly nonzero). The path length adds roughly 600 gas a level.

The SHA-256 precompile calls are only about 27,000 of the 303,000: 244
tweakable hashes of 102 or 118 bytes at 60 + 12 per word. The rest is
Solidity's buffer work in the chain loop -- one `abi.encodePacked`
allocation per chain step. A hand-written loop over a persistent
scratch buffer would cut the execution gas to a few tens of thousands;
the readable form is kept, because on the one hand the number is
already comparable to an ECDSA `ecrecover` batch or an ed25519
verification contract (both well above this), and on the other the
place this verifier belongs is behind a rollup or a light client, where
the gas is paid once per anchored batch rather than once per
signature.

## What an integrator holds

- The public key `(pkSeed, sfRoot, slRoot)`: 48 bytes. `slRoot` matters
  only to the digest; a stateful-only integration still has to supply
  it as the signer computed with.
- The signature: the counter, the leaf index and height, the 32 chain
  values and `255 - leafHeight` path values -- 522 bytes at depth 1,
  up to 4,602 at depth 255.
- The one-time rule: a stateful signature scheme signs each leaf at
  most once. The contract cannot see leaf reuse (it is stateless by
  design, so it can be called from other contracts and rollups); the
  caller tracks the leaf indices off chain and accepts each leaf once
  per public key, as the BIP draft's state does.

The signature values are 16 bytes each and packed two a word in the
ABI; a `bytes16[]` calldata argument is the natural shape on the
Ethereum side.

## Deployment

`solc --via-ir --optimize --optimize-runs 10000` (the settings the test
compiles with; the flat parameter list needs `via-IR`). The runtime
code is 3,059 bytes, so it fits a transaction with room to spare. No
constructor, no storage, no events: deploy once and `staticcall` it
from the contracts that need a verdict.
