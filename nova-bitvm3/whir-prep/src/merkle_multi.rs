//! In-circuit verification of Plonky3 `PrunedMerklePaths<F, 8>` (binary Poseidon2 Merkle tree,
//! `cap_height = 0`, power-of-two height `2^D`).
//!
//! Uses a left-to-right active-carry frontier scan that matches `p3_merkle_tree::pruning::walk_frontier`
//! wire order exactly, with top-level compaction when `2^{D - level} < slots.len()` to eliminate
//! unnecessary Poseidon2 compressions near the root.
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe};

use crate::{fast_field as ff, poseidon};

/// Exact mathematically tight upper bound on the number of pruned boundary siblings
/// for opening `target` distinct leaves in a binary Merkle tree of depth `depth`.
pub fn max_pruned_siblings(depth: usize, target: usize) -> usize {
    if target == 0 || depth == 0 {
        return 0;
    }
    let mut total = 0usize;
    for level in 0..depth {
        let pairs_at_level = 1usize << (depth - 1 - level);
        total += target.min(pairs_at_level);
    }
    total
}

#[derive(Clone)]
struct FrontierSlot {
    active: W,
    index: Vec<W>,
    digest: [Fe; 8],
}

fn select_bits<C: CircuitContext>(c: &mut C, sel: W, a: &[W], b: &[W]) -> Vec<W> {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| g::mux(c, sel, x, y))
        .collect()
}

fn eq_bits<C: CircuitContext>(c: &mut C, a: &[W], b: &[W]) -> W {
    assert_eq!(a.len(), b.len());
    if a.is_empty() {
        return TRUE_WIRE;
    }
    let diffs: Vec<W> = a.iter().zip(b.iter()).map(|(&x, &y)| g::xor(c, x, y)).collect();
    let any_diff = f::or_all(c, &diffs);
    g::not(c, any_diff)
}

/// Compare-swap two frontier slots by key `(!active, index)` so active slots come first
/// in strictly ascending `index` order.
#[allow(dead_code)]
fn compare_swap_slot<C: CircuitContext>(c: &mut C, a: &mut FrontierSlot, b: &mut FrontierSlot) {
    // Swap iff:
    //   (!a.active && b.active) || (a.active && b.active && a.index > b.index)
    let not_a = g::not(c, a.active);
    let a_inact_b_act = g::and(c, not_a, b.active);
    let both_act = g::and(c, a.active, b.active);
    let swap = if a.index.is_empty() {
        a_inact_b_act
    } else {
        let (_, a_ge_b) = g::sub(c, &a.index, &b.index, a.index.len());
        // Active indices are pairwise distinct, so a >= b iff a > b.
        let both_and_gt = g::and(c, both_act, a_ge_b);
        f::or(c, a_inact_b_act, both_and_gt)
    };

    // Swap active bit
    let da = g::xor(c, a.active, b.active);
    let sa = g::and(c, swap, da);
    a.active = g::xor(c, a.active, sa);
    b.active = g::xor(c, b.active, sa);

    // Swap index bits
    for i in 0..a.index.len() {
        let d = g::xor(c, a.index[i], b.index[i]);
        let s = g::and(c, swap, d);
        a.index[i] = g::xor(c, a.index[i], s);
        b.index[i] = g::xor(c, b.index[i], s);
    }

    // Swap digest (8 * 31 = 248 bits)
    for elem in 0..8 {
        for bit in 0..f::BITS {
            let d = g::xor(c, a.digest[elem].0[bit], b.digest[elem].0[bit]);
            let s = g::and(c, swap, d);
            a.digest[elem].0[bit] = g::xor(c, a.digest[elem].0[bit], s);
            b.digest[elem].0[bit] = g::xor(c, b.digest[elem].0[bit], s);
        }
    }
}

/// Compact active frontier slots to the front preserving ascending `index` order,
/// then truncate to `target_len`.
#[allow(dead_code)]
fn compact_slots<C: CircuitContext>(c: &mut C, slots: &mut Vec<FrontierSlot>, target_len: usize) {
    let n = slots.len();
    if n <= target_len {
        return;
    }
    let m = n.next_power_of_two();
    let mut p = 1usize;
    while p < m {
        let mut k = p;
        while k >= 1 {
            let mut j = k % p;
            while j + k < m {
                let limit = k.min(m - j - k);
                for i in 0..limit {
                    let lo = i + j;
                    let hi = i + j + k;
                    if (lo / (p * 2)) == (hi / (p * 2)) && hi < n {
                        let (left, right) = slots.split_at_mut(hi);
                        compare_swap_slot(c, &mut left[lo], &mut right[0]);
                    }
                }
                j += 2 * k;
            }
            k >>= 1;
        }
        p <<= 1;
    }
    slots.truncate(target_len);
}

/// Select a digest from `siblings[0..s_max]` using one-hot cursor `pos[0..s_max]`.
fn select_digest_one_hot<C: CircuitContext>(
    c: &mut C,
    pos: &[W],
    siblings: &[[Fe; 8]],
) -> [Fe; 8] {
    assert_eq!(pos.len(), siblings.len());
    let mut out: [Vec<W>; 8] = std::array::from_fn(|_| vec![FALSE_WIRE; f::BITS]);
    for (&p, dig) in pos.iter().zip(siblings.iter()) {
        if p == FALSE_WIRE {
            continue;
        }
        for elem in 0..8 {
            for bit in 0..f::BITS {
                let masked = g::and(c, p, dig[elem].0[bit]);
                out[elem][bit] = g::xor(c, out[elem][bit], masked);
            }
        }
    }
    std::array::from_fn(|e| Fe(out[e].clone()))
}

/// Advance one-hot cursor `pos[0..=s_max]` by `step` (0 or 1), updating `overflow`.
fn advance_cursor<C: CircuitContext>(c: &mut C, pos: &mut [W], step: W, overflow: &mut W) {
    let last = pos.len() - 1;
    let ov = g::and(c, step, pos[last]);
    *overflow = f::or(c, *overflow, ov);
    for s in (1..=last).rev() {
        pos[s] = g::mux(c, step, pos[s], pos[s - 1]);
    }
    pos[0] = g::mux(c, step, pos[0], FALSE_WIRE);
}

/// Verify a Plonky3 `PrunedMerklePaths` multiproof for `target` sorted unique leaves
/// in a binary Merkle tree of depth `depth` (`height = 2^depth`, `cap_height = 0`).
///
/// Enforces:
/// 1. All `target` opened leaves authenticate to `expected_root` at `sorted_indices`.
/// 2. Exact boundary sibling count equals `claimed_sibling_count` (no underflow/overflow).
/// 3. All unused padded sibling slots `s >= claimed_sibling_count` are strictly zero.
pub fn verify_pruned_merkle_multiproof<C: CircuitContext>(
    c: &mut C,
    depth: usize,
    leaf_digests: &[[Fe; 8]],
    sorted_indices: &[Vec<W>],
    claimed_sibling_count: &Fe,
    supplied_siblings: &[[Fe; 8]],
    expected_root: &[Fe; 8],
) -> W {
    let target = leaf_digests.len();
    assert_eq!(sorted_indices.len(), target);
    assert!(target >= 1);
    for idx in sorted_indices {
        assert_eq!(idx.len(), depth);
    }

    let s_max = supplied_siblings.len();
    let mut checks = Vec::new();

    // Depth 0: single-leaf tree, leaf digest IS the root, 0 siblings allowed.
    if depth == 0 {
        assert_eq!(target, 1);
        checks.push(poseidon::digest_eq(c, &leaf_digests[0], expected_root));
        checks.push(f::is_zero(c, claimed_sibling_count));
        for sib in supplied_siblings {
            for elem in sib {
                checks.push(f::is_zero(c, elem));
            }
        }
        return f::and_all(c, &checks);
    }

    let zero_digest: [Fe; 8] = std::array::from_fn(|_| Fe::zero());

    // Initial frontier at level 0.
    let mut slots: Vec<FrontierSlot> = (0..target)
        .map(|i| FrontierSlot {
            active: TRUE_WIRE,
            index: sorted_indices[i].clone(),
            digest: leaf_digests[i].clone(),
        })
        .collect();

    // One-hot cursor `pos[0..=s_max]`, initially at 0.
    let mut pos = vec![FALSE_WIRE; s_max + 1];
    pos[0] = TRUE_WIRE;
    let mut overflow = FALSE_WIRE;

    // Dense upper-tree representation once `2^{cur_bits - 1} < slots.len()`:
    // guarantees the information-theoretic minimum `min(Q, 2^{D - 1 - l})` compressions per level
    // (total `sum_l min(Q, 2^{D-1-l}) = Q + S_max - 1`, e.g. 57 instead of 70 for D=7, Q=14)
    // with ZERO sorting or compaction networks on the upper levels!
    let mut dense: Option<Vec<(W, [Fe; 8])>> = None;

    for level in 0..depth {
        let cur_bits = depth - level;
        let next_bits = cur_bits - 1;
        let nodes_at_level = 1usize << cur_bits;
        let parents_at_level = 1usize << next_bits;

        if dense.is_none() && parents_at_level < slots.len() {
            let mut buckets: Vec<(W, [Fe; 8])> =
                vec![(FALSE_WIRE, zero_digest.clone()); nodes_at_level];
            for (u, bucket) in buckets.iter_mut().enumerate() {
                let mut u_active = FALSE_WIRE;
                let mut u_dig = zero_digest.clone();
                let u_const = g::const_bits(u as u128, cur_bits);
                for sl in &slots {
                    let idx_eq = eq_bits(c, &sl.index, &u_const);
                    let hit = ff::and_safe(c, sl.active, idx_eq);
                    // Active indices are pairwise distinct -> at most one `hit` is 1 -> free XOR!
                    u_active = g::xor(c, u_active, hit);
                    for lane in 0..8 {
                        for b in 0..f::BITS {
                            let masked = ff::and_safe(c, hit, sl.digest[lane].0[b]);
                            u_dig[lane].0[b] = g::xor(c, u_dig[lane].0[b], masked);
                        }
                    }
                }
                *bucket = (u_active, u_dig);
            }
            dense = Some(buckets);
            slots.clear();
        }

        if let Some(cur_dense) = dense.take() {
            let mut next_dense: Vec<(W, [Fe; 8])> = Vec::with_capacity(parents_at_level);
            for p in 0..parents_at_level {
                let (l_act, ref l_dig) = cur_dense[2 * p];
                let (r_act, ref r_dig) = cur_dense[2 * p + 1];
                // Exactly 1 sibling needed iff l_act ^ r_act (FREE XOR!).
                let need_sib = g::xor(c, l_act, r_act);
                let sib = select_digest_one_hot(c, &pos[..s_max], supplied_siblings);
                advance_cursor(c, &mut pos, need_sib, &mut overflow);

                let left = poseidon::select_digest(c, l_act, &sib, l_dig);
                let right = poseidon::select_digest(c, r_act, &sib, r_dig);
                let parent_dig = poseidon::compress(c, &left, &right);
                let parent_act = ff::or_safe(c, l_act, r_act);
                next_dense.push((parent_act, parent_dig));
            }
            if next_bits == 0 {
                assert_eq!(next_dense.len(), 1);
                slots = vec![FrontierSlot {
                    active: next_dense[0].0,
                    index: vec![],
                    digest: next_dense[0].1.clone(),
                }];
            } else {
                dense = Some(next_dense);
            }
            continue;
        }

        // Special fast path at the top level (cur_bits == 1, slots.len() == 1 -> root!).
        if cur_bits == 1 {
            assert_eq!(slots.len(), 1);
            let s0 = &slots[0];
            let need_sib = s0.active;
            let sib = select_digest_one_hot(c, &pos[..s_max], supplied_siblings);
            advance_cursor(c, &mut pos, need_sib, &mut overflow);
            let bit0 = s0.index[0];
            let left = poseidon::select_digest(c, bit0, &s0.digest, &sib);
            let right = poseidon::select_digest(c, bit0, &sib, &s0.digest);
            let root = poseidon::compress(c, &left, &right);
            slots = vec![FrontierSlot {
                active: s0.active,
                index: vec![],
                digest: root,
            }];
            continue;
        }

        // General level: left-to-right active-carry scan.
        // Slot 0 seeds the carry; slots 1..n and final flush each emit at most ONE compress.
        let mut p_active = slots[0].active;
        let mut p_index = slots[0].index.clone();
        let mut p_digest = slots[0].digest.clone();

        let mut next_slots: Vec<FrontierSlot> = Vec::with_capacity(slots.len());

        for i in 1..slots.len() {
            let cur = &slots[i];
            let both_active = g::and(c, p_active, cur.active);
            let same_parent = eq_bits(c, &p_index[1..], &cur.index[1..]);
            let is_pair = g::and(c, both_active, same_parent);
            let not_same_parent = g::not(c, same_parent);
            let flush_p_unpaired = g::and(c, both_active, not_same_parent);
            let emit = f::or(c, is_pair, flush_p_unpaired);

            let sib = select_digest_one_hot(c, &pos[..s_max], supplied_siblings);
            advance_cursor(c, &mut pos, flush_p_unpaired, &mut overflow);

            // When is_pair: left = p_digest, right = cur.digest (since p_index < cur.index).
            // When flush_p_unpaired: left/right determined by p_index[0] with `sib`.
            let p_bit0 = p_index[0];
            let unp_left = poseidon::select_digest(c, p_bit0, &p_digest, &sib);
            let unp_right = poseidon::select_digest(c, p_bit0, &sib, &p_digest);
            let left = poseidon::select_digest(c, is_pair, &unp_left, &p_digest);
            let right = poseidon::select_digest(c, is_pair, &unp_right, &cur.digest);
            let parent_dig = poseidon::compress(c, &left, &right);

            next_slots.push(FrontierSlot {
                active: emit,
                index: p_index[1..].to_vec(),
                digest: parent_dig,
            });

            // Update carry P:
            // - if !cur.active: P unchanged
            // - if cur.active && is_pair: P becomes inactive
            // - if cur.active && !is_pair: P becomes cur
            let not_is_pair = g::not(c, is_pair);
            let load_cur = g::and(c, cur.active, not_is_pair);
            let not_cur = g::not(c, cur.active);
            let keep_p = g::and(c, p_active, not_cur);
            p_active = f::or(c, keep_p, load_cur);
            p_index = select_bits(c, load_cur, &p_index, &cur.index);
            p_digest = poseidon::select_digest(c, load_cur, &p_digest, &cur.digest);
        }

        // Final flush of remaining carry P at end of level.
        {
            let sib = select_digest_one_hot(c, &pos[..s_max], supplied_siblings);
            advance_cursor(c, &mut pos, p_active, &mut overflow);
            let p_bit0 = p_index[0];
            let left = poseidon::select_digest(c, p_bit0, &p_digest, &sib);
            let right = poseidon::select_digest(c, p_bit0, &sib, &p_digest);
            let parent_dig = poseidon::compress(c, &left, &right);
            next_slots.push(FrontierSlot {
                active: p_active,
                index: p_index[1..].to_vec(),
                digest: parent_dig,
            });
        }

        debug_assert!(next_slots.iter().all(|s| s.index.len() == next_bits));
        slots = next_slots;
    }

    assert_eq!(slots.len(), 1);
    checks.push(slots[0].active);
    checks.push(poseidon::digest_eq(c, &slots[0].digest, expected_root));
    checks.push(g::not(c, overflow));

    // Reconstruct consumed sibling count from one-hot `pos` using FREE XORs!
    let mut consumed_bits = vec![FALSE_WIRE; f::BITS];
    for (s, &p_s) in pos.iter().enumerate() {
        if p_s == FALSE_WIRE {
            continue;
        }
        for bit in 0..f::BITS {
            if (s >> bit) & 1 == 1 {
                consumed_bits[bit] = g::xor(c, consumed_bits[bit], p_s);
            }
        }
    }
    let consumed_fe = Fe(consumed_bits);
    checks.push(f::eq(c, &consumed_fe, claimed_sibling_count));

    // Canonical zero-padding: every slot s >= consumed_count MUST be all-zero.
    // Prefix-XOR of one-hot `pos[0..=s]` is TRUE iff consumed_count <= s (ZERO ANDs!).
    let mut prefix = FALSE_WIRE;
    for s in 0..s_max {
        prefix = g::xor(c, prefix, pos[s]);
        // If `prefix == 1` (unused), supplied_siblings[s] must equal zero_digest.
        let is_zero_dig = poseidon::digest_eq(c, &supplied_siblings[s], &zero_digest);
        // Require !prefix || is_zero_dig  <=>  !(prefix && !is_zero_dig)
        let not_zero = g::not(c, is_zero_dig);
        let bad_pad = g::and(c, prefix, not_zero);
        checks.push(g::not(c, bad_pad));
    }

    f::and_all(c, &checks)
}
