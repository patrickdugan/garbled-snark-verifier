use garbled_snark_verifier::CircuitContext;
use m14_circuit::field::{self as f, Fe};
use m12_gates::W;
#[derive(Clone,Debug)]
pub struct Q(pub [Fe;5]);
impl Q {
 pub fn constant(x:[u32;5])->Self{Self(x.map(Fe::constant))}
 pub fn scalar(x:u32)->Self{Self::constant([x,0,0,0,0])}
 pub fn from_wires(w:&[W])->Self{assert_eq!(w.len(),155);Self(std::array::from_fn(|i|Fe::from_wires(&w[31*i..31*(i+1)])))}
 pub fn flatten(&self)->Vec<W>{self.0.iter().flat_map(|x|x.0.iter().copied()).collect()}
}
pub fn canonical<C:CircuitContext>(c:&mut C,a:&Q)->W{let v:Vec<_>=a.0.iter().map(|x|f::is_canonical(c,&x.0)).collect();f::and_all(c,&v)}
pub fn eq<C:CircuitContext>(c:&mut C,a:&Q,b:&Q)->W{let v:Vec<_>=(0..5).map(|i|f::eq(c,&a.0[i],&b.0[i])).collect();f::and_all(c,&v)}
pub fn add<C:CircuitContext>(c:&mut C,a:&Q,b:&Q)->Q{Q(std::array::from_fn(|i|f::add(c,&a.0[i],&b.0[i])))}
pub fn sub<C:CircuitContext>(c:&mut C,a:&Q,b:&Q)->Q{Q(std::array::from_fn(|i|f::sub(c,&a.0[i],&b.0[i])))}
pub fn scale<C:CircuitContext>(c:&mut C,a:&Q,k:u32)->Q{Q(std::array::from_fn(|i|f::mul_const(c,&a.0[i],k)))}
fn reduce<C:CircuitContext>(c:&mut C,mut t:[Fe;9])->Q{
 // X^5 = 1 - X^2, descend because high terms may create more high terms.
 for k in (5..9).rev(){let v=t[k].clone();t[k-5]=f::add(c,&t[k-5],&v);t[k-3]=f::sub(c,&t[k-3],&v);}
 Q(std::array::from_fn(|i|t[i].clone()))
}
pub fn mul_school<C:CircuitContext>(c:&mut C,a:&Q,b:&Q)->Q{
 let mut t:[Fe;9]=std::array::from_fn(|_|Fe::zero());
 for i in 0..5{for j in 0..5{let v=f::mul(c,&a.0[i],&b.0[j]);t[i+j]=f::add(c,&t[i+j],&v);}}
 reduce(c,t)
}
/// 15 base field multiplications (5 diagonal, 10 paired cross terms).
pub fn mul<C:CircuitContext>(c:&mut C,a:&Q,b:&Q)->Q{
 let d:[Fe;5]=std::array::from_fn(|i|f::mul(c,&a.0[i],&b.0[i]));
 let mut t:[Fe;9]=std::array::from_fn(|_|Fe::zero());
 for i in 0..5{t[2*i]=d[i].clone();}
 for i in 0..5{for j in i+1..5{
 let aa=f::add(c,&a.0[i],&a.0[j]);let bb=f::add(c,&b.0[i],&b.0[j]);
 let v=f::mul(c,&aa,&bb);let v=f::sub(c,&v,&d[i]);let v=f::sub(c,&v,&d[j]);t[i+j]=f::add(c,&t[i+j],&v);
 }}
 reduce(c,t)
}
