use garbled_snark_verifier::{CircuitContext, circuit::TRUE_WIRE};
use m12_gates::{self as g, W};
use m14_circuit::field::{self as f, Fe, P};

#[derive(Clone, Debug)]
pub struct Q(pub [Fe; 5]);

impl Q {
    pub fn constant(x: [u32; 5]) -> Self {
        Self(x.map(Fe::constant))
    }
    pub fn zero() -> Self {
        Self::constant([0; 5])
    }
    pub fn one() -> Self {
        Self::constant([1, 0, 0, 0, 0])
    }
    pub fn scalar(x: u32) -> Self {
        Self::constant([x, 0, 0, 0, 0])
    }
    pub fn from_base(x: &Fe) -> Self {
        Self([x.clone(), Fe::zero(), Fe::zero(), Fe::zero(), Fe::zero()])
    }
    pub fn from_wires(w: &[W]) -> Self {
        assert_eq!(w.len(), 155);
        Self(std::array::from_fn(|i| Fe::from_wires(&w[31 * i..31 * (i + 1)])))
    }
    pub fn flatten(&self) -> Vec<W> {
        self.0.iter().flat_map(|x| x.0.iter().copied()).collect()
    }
    pub fn as_constant(&self) -> Option<[u32; 5]> {
        let mut out = [0u32; 5];
        for i in 0..5 {
            out[i] = self.0[i].as_constant()?;
        }
        Some(out)
    }
}

pub fn canonical<C: CircuitContext>(c: &mut C, a: &Q) -> W {
    let v: Vec<_> = a.0.iter().map(|x| f::is_canonical(c, &x.0)).collect();
    f::and_all(c, &v)
}

pub fn eq<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> W {
    let v: Vec<_> = (0..5).map(|i| f::eq(c, &a.0[i], &b.0[i])).collect();
    f::and_all(c, &v)
}

pub fn is_zero<C: CircuitContext>(c: &mut C, a: &Q) -> W {
    let all: Vec<W> = a.0.iter().flat_map(|x| x.0.iter().copied()).collect();
    let nz = f::or_all(c, &all);
    g::not(c, nz)
}

/// s = 0 -> a, s = 1 -> b.
pub fn select<C: CircuitContext>(c: &mut C, s: W, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| f::select(c, s, &a.0[i], &b.0[i])))
}

pub fn add<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| f::add(c, &a.0[i], &b.0[i])))
}

pub fn sub<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    Q(std::array::from_fn(|i| f::sub(c, &a.0[i], &b.0[i])))
}

pub fn neg<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    Q(std::array::from_fn(|i| f::neg(c, &a.0[i])))
}

pub fn double<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    Q(std::array::from_fn(|i| f::double(c, &a.0[i])))
}

pub fn scale<C: CircuitContext>(c: &mut C, a: &Q, k: u32) -> Q {
    assert!(k < P);
    if k == 2 {
        return double(c, a);
    }
    Q(std::array::from_fn(|i| f::mul_const(c, &a.0[i], k)))
}

pub fn mul_base<C: CircuitContext>(c: &mut C, a: &Q, b: &Fe) -> Q {
    if let Some(k) = b.as_constant() {
        return scale(c, a, k);
    }
    Q(std::array::from_fn(|i| f::mul(c, &a.0[i], b)))
}

fn reduce<C: CircuitContext>(c: &mut C, mut t: [Fe; 9]) -> Q {
    // X^5 = 1 - X^2, descend because high terms may create more high terms.
    for k in (5..9).rev() {
        let v = t[k].clone();
        t[k - 5] = f::add(c, &t[k - 5], &v);
        t[k - 3] = f::sub(c, &t[k - 3], &v);
    }
    Q(std::array::from_fn(|i| t[i].clone()))
}

/// 25-product schoolbook quintic multiplier over F[X]/(X^5 + X^2 - 1).
pub fn mul_school<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    let mut t: [Fe; 9] = std::array::from_fn(|_| Fe::zero());
    for i in 0..5 {
        for j in 0..5 {
            let v = f::mul(c, &a.0[i], &b.0[j]);
            t[i + j] = f::add(c, &t[i + j], &v);
        }
    }
    reduce(c, t)
}

/// 15-product pair-symmetric quintic multiplier (5 diagonal, 10 paired cross terms).
pub fn mul<C: CircuitContext>(c: &mut C, a: &Q, b: &Q) -> Q {
    let d: [Fe; 5] = std::array::from_fn(|i| f::mul(c, &a.0[i], &b.0[i]));
    let mut t: [Fe; 9] = std::array::from_fn(|_| Fe::zero());
    for i in 0..5 {
        t[2 * i] = d[i].clone();
    }
    for i in 0..5 {
        for j in i + 1..5 {
            let aa = f::add(c, &a.0[i], &a.0[j]);
            let bb = f::add(c, &b.0[i], &b.0[j]);
            let v = f::mul(c, &aa, &bb);
            let v = f::sub(c, &v, &d[i]);
            let v = f::sub(c, &v, &d[j]);
            t[i + j] = f::add(c, &t[i + j], &v);
        }
    }
    reduce(c, t)
}

/// Square in F[X]/(X^5 + X^2 - 1).
pub fn square<C: CircuitContext>(c: &mut C, a: &Q) -> Q {
    mul(c, a, a)
}

pub fn eq_constant<C: CircuitContext>(c: &mut C, a: &Q, k: [u32; 5]) -> W {
    if let Some(v) = a.as_constant() {
        return if v == k { TRUE_WIRE } else { garbled_snark_verifier::circuit::FALSE_WIRE };
    }
    eq(c, a, &Q::constant(k))
}
