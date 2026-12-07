//! Experimental BLAKE3 binary commitments for WHIR-BITVM-02.
//! This is a new commitment scheme, NOT a compatible replacement for Poseidon2 MMCS.
//! The caller must pin profile, tree depth, width and ordering in the statement.
//! All digests are 32 bytes, represented as little-endian bit wires.
//! No change to the production verifier or its Fiat-Shamir transcript.
use garbled_snark_verifier::CircuitContext;
use m12_gates::{self as g, W};
use m14_circuit::{field::{self as f, Fe}, hash};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeProfile {
    /// Explicit node tag; hashes 65 bytes (two BLAKE3 blocks).
    Tagged,
    /// Leaf frames have length 5 mod 4 = 1 mod 4, hence never 64.
    /// Internal node frames are exactly 64 bytes. Use a separate scheme ID.
    LengthSeparated,
}
fn byte_wires(bytes: &[u8]) -> Vec<W> {
    bytes.iter().flat_map(|b| g::const_bits(*b as u128, 8)).collect()
}
/// Leaf frame = 0x00 || width:u32le || canonical elements:u32le.
/// Returns digest and validity separately; a verifier MUST conjoin validity.
pub fn leaf<C: CircuitContext>(c: &mut C, row: &[Fe]) -> (hash::Digest, W) {
    assert!(!row.is_empty());
    let width = u32::try_from(row.len()).expect("width exceeds u32");
    let mut frame = byte_wires(&[0]);
    frame.extend(byte_wires(&width.to_le_bytes()));
    let checks: Vec<W> = row.iter().map(|x| f::is_canonical(c, &x.0)).collect();
    for x in row {
        frame.extend(x.le_bits32());
    }
    let valid = f::and_all(c, &checks);
    (hash::blake3(c, &frame), valid)
}
/// Binary internal node. Ordered children, full 256-bit digests.
pub fn node<C: CircuitContext>(c: &mut C, l: &[W], r: &[W], profile: NodeProfile) -> hash::Digest {
    assert_eq!(l.len(), 256);
    assert_eq!(r.len(), 256);
    let mut frame = match profile {
        NodeProfile::Tagged => byte_wires(&[1]),
        NodeProfile::LengthSeparated => Vec::new(),
    };
    frame.extend_from_slice(l);
    frame.extend_from_slice(r);
    hash::blake3(c, &frame)
}
/// Bottom-up sibling list and little-endian index bits. Depth is fixed by the caller.
pub fn path_root<C: CircuitContext>(c: &mut C, digest: &[W], index: &[W], siblings: &[hash::Digest], profile: NodeProfile) -> hash::Digest {
    assert_eq!(digest.len(), 256);
    assert_eq!(index.len(), siblings.len());
    let mut cur = digest.to_vec();
    for (&bit, sib) in index.iter().zip(siblings) {
        assert_eq!(sib.len(), 256);
        let l: Vec<W> = cur.iter().zip(sib).map(|(&a, &b)| g::mux(c, bit, a, b)).collect();
        let r: Vec<W> = cur.iter().zip(sib).zip(&l).map(|((&a, &b), &x)| {
            let ab = g::xor(c, a, b);
            g::xor(c, ab, x)
        }).collect();
        cur = node(c, &l, &r, profile);
    }
    cur
}
/// Fixed-shape prototype. An invalid field encoding or inconsistent root fails.
pub fn verify_path<C: CircuitContext>(c: &mut C, row: &[Fe], index: &[W], siblings: &[hash::Digest], expected_root: &[W], profile: NodeProfile) -> W {
    assert_eq!(expected_root.len(), 256);
    let (digest, valid) = leaf(c, row);
    let actual = path_root(c, &digest, index, siblings, profile);
    let equal = hash::digest_eq(c, &actual, expected_root);
    g::and(c, valid, equal)
}
