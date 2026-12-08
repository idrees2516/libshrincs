// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SHRINCS stateful signature verification on Ethereum.
/// @notice Verifies one stateful SHRINCS signature against its public key,
///         using the SHA-256 precompile (0x02) for every hash.  The
///         algorithm is the stateful lane's own (fpga/rtl/sf_lane.v, and
///         fpga/py/model.py, the executable reference both the lanes and
///         the C library are checked against): a message digest, a ground
///         counter whose nibbles must sum to the scheme constant, 32 WOTS
///         chains walked to their tips, the tips hashed to a leaf, and the
///         leaf walked up the authentication path to the root.
///
///         The message is fixed at 32 bytes and the context empty, as in
///         the lanes; `pkSeed`, `sfRoot` and `slRoot` together are the
///         public key; `slRoot` takes part only in the message digest.
///
///         The contract is a pure function of its inputs: no storage, no
///         events, no state.  A stateful scheme's one-time property is
///         the caller's to enforce (track the leaf indices off chain and
///         accept a leaf at most once per public key).
contract StatefulVerifier {
    // The SHA-256 precompile.
    uint256 private constant SHA256 = 2;

    // Scheme parameters, the lane's own.
    uint256 private constant CONSTANT_SUM = 240;
    uint256 private constant CHAIN_TOP = 15;
    uint256 private constant CHAINS = 32;
    uint256 private constant T_CHAIN = 16;
    uint256 private constant T_PK = 17;
    uint256 private constant T_TREE = 18;
    uint256 private constant T_GRIND = 22;
    uint256 private constant XMSS_HEIGHT = 255;

    /// @notice Verify a stateful SHRINCS signature.
    /// @param pkSeed    the public key's seed (16 bytes).
    /// @param sfRoot    the public key's stateful root (16 bytes).
    /// @param slRoot    the public key's stateless root (16 bytes; used
    ///                  only by the message digest).
    /// @param R         the signature's randomizer (16 bytes).
    /// @param message   the signed message (32 bytes).
    /// @param counter   the grinding counter.
    /// @param leafIndex the leaf's index within the tree.
    /// @param leafHeight the leaf's height; the authentication path must
    ///                  be 255 - leafHeight entries.
    /// @param chains    the 32 signature chain values (16 bytes each).
    /// @param path      the authentication path (16 bytes per level).
    /// @return true exactly when the signature verifies.
    function verify(
        bytes16 pkSeed,
        bytes16 sfRoot,
        bytes16 slRoot,
        bytes16 R,
        bytes32 message,
        uint16 counter,
        uint64 leafIndex,
        uint8 leafHeight,
        bytes16[32] calldata chains,
        bytes16[] calldata path
    ) external view returns (bool) {
        if (leafHeight == XMSS_HEIGHT) return false;    // malformed, as the lane
        uint256 depth = XMSS_HEIGHT - uint256(leafHeight);
        if (path.length != depth) return false;         // malformed, as the lane

        // The 64-byte block every tweakable hash starts with: pk_seed
        // padded with zero bytes (16 + 32 + 16).
        bytes memory pre = abi.encodePacked(pkSeed, bytes32(0), bytes16(0));

        // The 9-byte leaf address the digest and the grind share.
        bytes memory leaf = abi.encodePacked(leafHeight, leafIndex);

        // The message digest: two plain SHA-256 calls, as the lane.
        bytes32 d1 = _sha(abi.encodePacked(R, pkSeed, sfRoot, leaf, hex"0000", slRoot, message));
        bytes32 digest = _sha(abi.encodePacked(R, pkSeed, d1, leaf));

        // The grinding hash: a 10-byte address, the digest, eight zero
        // bytes, the counter.  The 32 nibbles must sum to the constant.
        bytes16 ground = _th(pre, abi.encodePacked(leafHeight, leafIndex, uint8(T_GRIND),
                                                   digest, bytes8(0), counter));
        uint256 sum;
        uint256[32] memory p;
        for (uint256 i = 0; i < 32; i++) {
            p[i] = (i & 1) == 0 ? uint8(ground[i >> 1]) >> 4 : uint8(ground[i >> 1]) & 15;
            sum += p[i];
        }
        if (sum != CONSTANT_SUM) return false;

        // The 32 chains, each from its signature value to the top.  The
        // tweakable hash is SHA-256 of the padded seed block, a 22-byte
        // address and the 16-byte value; the first 16 bytes of the digest
        // are kept.
        bytes16[32] memory tips;
        for (uint256 i = 0; i < CHAINS; i++) {
            bytes16 v = chains[i];
            for (uint256 j = p[i]; j < CHAIN_TOP; j++) {
                v = _th(pre, abi.encodePacked(leafHeight, leafIndex, uint8(T_CHAIN),
                                               uint32(0), uint32(i), uint32(j), v));
            }
            tips[i] = v;
        }

        // The leaf: the tips hashed under the public-key address.  The 32
        // tips pack into 512 bytes, two a word (abi.encodePacked would pad
        // array elements, so the buffer is built by hand; a `bytes` value
        // packs as it stands).
        bytes memory tipsBuf = new bytes(512);
        for (uint256 i = 0; i < 16; i++) {
            uint256 hi = uint256(uint128(tips[2 * i])) << 128;
            uint256 lo = uint256(uint128(tips[2 * i + 1]));
            assembly ("memory-safe") {
                mstore(add(add(tipsBuf, 32), mul(i, 32)), or(hi, lo))
            }
        }
        bytes16 node = _th(pre, abi.encodePacked(leafHeight, leafIndex, uint8(T_PK),
                                                 uint32(0), uint32(0), uint32(0),
                                                 tipsBuf));

        // Up the authentication path to the root.
        uint256 a = leafIndex;
        for (uint256 level = 0; level < depth; level++) {
            bytes16 sib = path[level];
            bytes memory pair = (a & 1) == 0 ? abi.encodePacked(node, sib)
                                             : abi.encodePacked(sib, node);
            a >>= 1;
            node = _th(pre, abi.encodePacked(uint8(leafHeight + level + 1), uint64(a),
                                             uint8(T_TREE), uint32(0), uint32(0),
                                             uint32(0), pair));
        }

        // The root against the public key, and the leaf index must be in
        // range for the depth.
        return node == sfRoot && (leafIndex >> depth) == 0;
    }

    /// @dev SHA-256 of `input`, the precompile.
    function _sha(bytes memory input) private view returns (bytes32 out) {
        bool ok;
        assembly {
            ok := staticcall(gas(), SHA256, add(input, 32), mload(input), 0, 32)
            if iszero(ok) { invalid() }
            out := mload(0)
        }
    }

    /// @dev The lane's tweakable hash: the first 16 bytes of the SHA-256
    ///      of the padded seed block and `rest`.
    function _th(bytes memory pre, bytes memory rest) private view returns (bytes16) {
        // One buffer, so the precompile sees the seed block and the rest
        // as one message, as the lane feeds it.
        bytes memory buf = abi.encodePacked(pre, rest);
        return bytes16(_sha(buf));
    }
}
