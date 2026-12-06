//! WHIR profile: canonical Poseidon2, not the legacy SP1 Montgomery diffusion.
use garbled_snark_verifier::{
    CircuitContext,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe, P, addp, mulp};

use crate::{constants::*, quintic::Q};

/// KoalaBearParameters::MAX_SINGLE_SAMPLE_BITS = 24.
pub const MAX_SINGLE_SAMPLE_BITS: usize = 24;

/// KoalaBearParameters::SAMPLING_BITS_M[bits] = P & !((1 << bits) - 1) for bits > 0.
pub const fn sampling_bits_threshold(bits: usize) -> u32 {
    if bits == 0 {
        P
    } else {
        let mask = !((1u64 << bits) - 1);
        ((P as u64) & mask) as u32
    }
}

fn add_fe<C: CircuitContext>(c: &mut C, a: &Fe, b: &Fe) -> Fe {
    match (a.as_constant(), b.as_constant()) {
        (Some(x), Some(y)) => Fe::constant(addp(x, y)),
        _ => f::add(c, a, b),
    }
}

fn mul_const_safe<C: CircuitContext>(c: &mut C, a: &Fe, k: u32) -> Fe {
    if let Some(x) = a.as_constant() {
        return Fe::constant(mulp(x, k));
    }
    if k == 2 {
        return f::double(c, a);
    }
    if k == P - 2 {
        let d = f::double(c, a);
        return f::neg(c, &d);
    }
    f::mul_const(c, a, k)
}

fn cube<C: CircuitContext>(c: &mut C, a: &Fe) -> Fe {
    if let Some(x) = a.as_constant() {
        return Fe::constant(mulp(mulp(x, x), x));
    }
    let t = f::square(c, a);
    f::mul(c, &t, a)
}

fn external<C: CircuitContext>(c: &mut C, s: &mut [Fe]) {
    let mat = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
    for block in s.chunks_exact_mut(4) {
        let old = block.to_vec();
        for i in 0..4 {
            let mut a = Fe::zero();
            for j in 0..4 {
                let t = mul_const_safe(c, &old[j], mat[i][j]);
                a = add_fe(c, &a, &t);
            }
            block[i] = a;
        }
    }
    let sums: [Fe; 4] = std::array::from_fn(|k| {
        let mut a = Fe::zero();
        for j in (k..s.len()).step_by(4) {
            a = add_fe(c, &a, &s[j]);
        }
        a
    });
    for i in 0..s.len() {
        s[i] = add_fe(c, &s[i], &sums[i % 4]);
    }
}

fn full<C: CircuitContext>(c: &mut C, s: &mut [Fe], rc: &[u32]) {
    for row in rc.chunks_exact(s.len()) {
        for i in 0..s.len() {
            let a = add_fe(c, &s[i], &Fe::constant(row[i]));
            s[i] = cube(c, &a);
        }
        external(c, s);
    }
}

pub fn permute<C: CircuitContext>(c: &mut C, s: &mut [Fe]) {
    let (a, b, d, diag): (&[u32], &[u32], &[u32], &[u32]) = match s.len() {
        16 => (&RC_16_EXTERNAL_INITIAL, &RC_16_INTERNAL, &RC_16_EXTERNAL_FINAL, &DIAG_16),
        24 => (&RC_24_EXTERNAL_INITIAL, &RC_24_INTERNAL, &RC_24_EXTERNAL_FINAL, &DIAG_24),
        _ => panic!("width"),
    };
    external(c, s);
    full(c, s, a);
    for &r in b {
        let x = add_fe(c, &s[0], &Fe::constant(r));
        s[0] = cube(c, &x);
        let mut sum = Fe::zero();
        for x in s.iter() {
            sum = add_fe(c, &sum, x);
        }
        for i in 0..s.len() {
            let x = mul_const_safe(c, &s[i], diag[i]);
            s[i] = add_fe(c, &sum, &x);
        }
    }
    full(c, s, d);
}

/// Fixed-length leaf hash only. Width 24, rate 16, output 8 (`PaddingFreeSponge<Poseidon24, 24, 16, 8>`).
pub fn leaf<C: CircuitContext>(c: &mut C, input: &[Fe]) -> [Fe; 8] {
    let mut s: [Fe; 24] = std::array::from_fn(|_| Fe::zero());
    for chunk in input.chunks(16) {
        s[..chunk.len()].clone_from_slice(chunk);
        permute(c, &mut s);
    }
    std::array::from_fn(|i| s[i].clone())
}

/// 2-to-1 Merkle node compression (`TruncatedPermutation<Poseidon16, 2, 8, 16>`).
pub fn compress<C: CircuitContext>(c: &mut C, a: &[Fe; 8], b: &[Fe; 8]) -> [Fe; 8] {
    let mut s = a.to_vec();
    s.extend_from_slice(b);
    permute(c, &mut s);
    std::array::from_fn(|i| s[i].clone())
}

pub fn digest_eq<C: CircuitContext>(c: &mut C, a: &[Fe; 8], b: &[Fe; 8]) -> W {
    let eqs: Vec<W> = (0..8).map(|i| f::eq(c, &a[i], &b[i])).collect();
    f::and_all(c, &eqs)
}

pub fn select_digest<C: CircuitContext>(c: &mut C, s: W, a: &[Fe; 8], b: &[Fe; 8]) -> [Fe; 8] {
    std::array::from_fn(|i| f::select(c, s, &a[i], &b[i]))
}

/// Recompute Merkle root from leaf digest, little-endian bit path `index_bits`, and sibling digests.
/// At level `l`, if `index_bits[l] == 0`, current node is left child; if `1`, current node is right child.
pub fn merkle_path_root<C: CircuitContext>(
    c: &mut C,
    leaf_digest: &[Fe; 8],
    index_bits: &[W],
    siblings: &[[Fe; 8]],
) -> [Fe; 8] {
    assert_eq!(index_bits.len(), siblings.len());
    let mut cur = leaf_digest.clone();
    for (bit, sib) in index_bits.iter().zip(siblings.iter()) {
        let left = select_digest(c, *bit, &cur, sib);
        let right = select_digest(c, *bit, sib, &cur);
        cur = compress(c, &left, &right);
    }
    cur
}

/// Return TRUE wire iff 31-bit canonical field element `x < bound` (`bound <= P`).
pub fn lt_const<C: CircuitContext>(c: &mut C, x: &Fe, bound: u32) -> W {
    if bound >= P {
        return TRUE_WIRE;
    }
    if bound == 0 {
        return FALSE_WIRE;
    }
    if bound == P - 1 {
        // Since x is canonical (< P), x < P - 1 iff x != P - 1.
        let is_max = f::eq(c, x, &Fe::constant(P - 1));
        return g::not(c, is_max);
    }
    let kb = g::const_bits(bound as u128, f::BITS);
    let (_, ge) = g::sub(c, &x.0, &kb, f::BITS);
    g::not(c, ge)
}

#[derive(Clone, Debug)]
pub struct Challenger {
    pub state: [Fe; 16],
    pub input: Vec<Fe>,
    pub output: Vec<Fe>,
}

impl Challenger {
    pub fn new() -> Self {
        Self {
            state: std::array::from_fn(|_| Fe::zero()),
            input: vec![],
            output: vec![],
        }
    }

    pub(crate) fn duplex<C: CircuitContext>(&mut self, c: &mut C) {
        let n = self.input.len();
        assert!(n <= 8);
        if n != 0 {
            self.state[..n].clone_from_slice(&self.input);
            for i in n..8 {
                self.state[i] = Fe::zero();
            }
            self.state[8] = add_fe(c, &self.state[8], &Fe::constant(n as u32));
        }
        self.input.clear();
        permute(c, &mut self.state);
        self.output = self.state[..8].to_vec();
    }

    pub fn observe<C: CircuitContext>(&mut self, c: &mut C, x: &Fe) {
        self.output.clear();
        self.input.push(x.clone());
        if self.input.len() == 8 {
            self.duplex(c);
        }
    }

    pub fn observe_slice<C: CircuitContext>(&mut self, c: &mut C, xs: &[Fe]) {
        for x in xs {
            self.observe(c, x);
        }
    }

    pub fn observe_ext<C: CircuitContext>(&mut self, c: &mut C, x: &Q) {
        for a in &x.0 {
            self.observe(c, a);
        }
    }

    pub fn sample<C: CircuitContext>(&mut self, c: &mut C) -> Fe {
        if !self.input.is_empty() || self.output.is_empty() {
            self.duplex(c);
        }
        self.output.pop().unwrap()
    }

    pub fn sample_ext<C: CircuitContext>(&mut self, c: &mut C) -> Q {
        Q(std::array::from_fn(|_| self.sample(c)))
    }

    /// Biased sampler matching `CanSampleBits::sample_bits` (used by PoW `check_witness`).
    /// Must NOT be used where uniform query sampling (`sample_uniform_bits`) is required.
    pub fn sample_bits<C: CircuitContext>(&mut self, c: &mut C, n: usize) -> Vec<W> {
        assert!(n <= 30);
        if n == 0 {
            return vec![];
        }
        self.sample(c).0[..n].to_vec()
    }

    /// Exact Plonky3 `GrindingChallenger::check_witness(bits, witness)`:
    /// if `bits == 0`, returns `TRUE_WIRE` without modifying challenger state;
    /// otherwise observes `witness`, calls `sample_bits(bits)`, and checks all `bits` are 0.
    pub fn check_witness<C: CircuitContext>(&mut self, c: &mut C, bits: usize, witness: &Fe) -> W {
        assert!(bits <= 30);
        if bits == 0 {
            return TRUE_WIRE;
        }
        self.observe(c, witness);
        let low = self.sample_bits(c, bits);
        let any_one = f::or_all(c, &low);
        g::not(c, any_one)
    }

    /// Exact single-draw fail-closed uniform bit sampler matching `KoalaBear::SAMPLING_BITS_M`.
    /// Returns `(bits_le, accepted)` where `accepted` is TRUE iff the sampled field element(s)
    /// satisfy the exact rejection threshold `< SAMPLING_BITS_M[k]` (for KoalaBear, `< P - 1`).
    /// Completeness failure probability per draw: `1 / P` for `bits <= 24`, `~2 / P` for `bits > 24`.
    pub fn sample_uniform_bits_fail_closed<C: CircuitContext>(
        &mut self,
        c: &mut C,
        bits: usize,
    ) -> (Vec<W>, W) {
        assert!(bits <= 30);
        if bits == 0 {
            return (vec![], TRUE_WIRE);
        }
        if bits <= MAX_SINGLE_SAMPLE_BITS {
            let m = sampling_bits_threshold(bits);
            let r = self.sample(c);
            let ok = lt_const(c, &r, m);
            (r.0[..bits].to_vec(), ok)
        } else {
            let h1 = bits / 2;
            let h2 = bits - h1;
            let r1 = self.sample(c);
            let ok1 = lt_const(c, &r1, sampling_bits_threshold(h1));
            let r2 = self.sample(c);
            let ok2 = lt_const(c, &r2, sampling_bits_threshold(h2));
            let mut out = r1.0[..h1].to_vec();
            out.extend_from_slice(&r2.0[..h2]);
            (out, g::and(c, ok1, ok2))
        }
    }

    pub fn finalize<C: CircuitContext>(mut self, c: &mut C) -> [Fe; 8] {
        self.duplex(c);
        std::array::from_fn(|i| self.state[i].clone())
    }
}

impl Default for Challenger {
    fn default() -> Self {
        Self::new()
    }
}
