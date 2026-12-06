//! WHIR profile: canonical Poseidon2, not the legacy SP1 Montgomery diffusion.
use garbled_snark_verifier::CircuitContext;
use m14_circuit::field::{self as f,Fe};
use m12_gates::W;
use crate::{constants::*,quintic::Q};
fn cube<C:CircuitContext>(c:&mut C,a:&Fe)->Fe{let t=f::square(c,a);f::mul(c,&t,a)}
fn external<C:CircuitContext>(c:&mut C,s:&mut[Fe]){
 let mat=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]];
 for block in s.chunks_exact_mut(4){let old=block.to_vec();for i in 0..4{
 let mut a=Fe::zero();for j in 0..4{let t=f::mul_const(c,&old[j],mat[i][j]);a=f::add(c,&a,&t);}block[i]=a;}}
 let sums:[Fe;4]=std::array::from_fn(|k|{let mut a=Fe::zero();for j in (k..s.len()).step_by(4){a=f::add(c,&a,&s[j]);}a});
 for i in 0..s.len(){s[i]=f::add(c,&s[i],&sums[i%4]);}
}
fn full<C:CircuitContext>(c:&mut C,s:&mut[Fe],rc:&[u32]){
 for row in rc.chunks_exact(s.len()){for i in 0..s.len(){let a=f::add(c,&s[i],&Fe::constant(row[i]));s[i]=cube(c,&a);}external(c,s);}
}
pub fn permute<C:CircuitContext>(c:&mut C,s:&mut[Fe]){
 let (a,b,d,diag):(&[u32],&[u32],&[u32],&[u32])=match s.len(){16=>(&RC_16_EXTERNAL_INITIAL,&RC_16_INTERNAL,&RC_16_EXTERNAL_FINAL,&DIAG_16),24=>(&RC_24_EXTERNAL_INITIAL,&RC_24_INTERNAL,&RC_24_EXTERNAL_FINAL,&DIAG_24),_=>panic!("width")};
 external(c,s);full(c,s,a);
 for &r in b{let x=f::add(c,&s[0],&Fe::constant(r));s[0]=cube(c,&x);let mut sum=Fe::zero();for x in s.iter(){sum=f::add(c,&sum,x);}for i in 0..s.len(){let x=f::mul_const(c,&s[i],diag[i]);s[i]=f::add(c,&sum,&x);}}
 full(c,s,d);
}
/// Fixed-length leaf hash only. Width 24, rate 16, output 8.
pub fn leaf<C:CircuitContext>(c:&mut C,input:&[Fe])->[Fe;8]{
 let mut s:[Fe;24]=std::array::from_fn(|_|Fe::zero());
 for chunk in input.chunks(16){s[..chunk.len()].clone_from_slice(chunk);permute(c,&mut s);}
 std::array::from_fn(|i|s[i].clone())
}
pub fn compress<C:CircuitContext>(c:&mut C,a:&[Fe;8],b:&[Fe;8])->[Fe;8]{
 let mut s=a.to_vec();s.extend_from_slice(b);permute(c,&mut s);std::array::from_fn(|i|s[i].clone())
}
pub struct Challenger{state:[Fe;16],input:Vec<Fe>,output:Vec<Fe>}
impl Challenger{
 pub fn new()->Self{Self{state:std::array::from_fn(|_|Fe::zero()),input:vec![],output:vec![]}}
 fn duplex<C:CircuitContext>(&mut self,c:&mut C){
 let n=self.input.len();if n!=0{self.state[..n].clone_from_slice(&self.input);for i in n..8{self.state[i]=Fe::zero();}self.state[8]=f::add(c,&self.state[8],&Fe::constant(n as u32));}
 self.input.clear();permute(c,&mut self.state);self.output=self.state[..8].to_vec();
 }
 pub fn observe<C:CircuitContext>(&mut self,c:&mut C,x:&Fe){self.output.clear();self.input.push(x.clone());if self.input.len()==8{self.duplex(c);}}
 pub fn observe_ext<C:CircuitContext>(&mut self,c:&mut C,x:&Q){for a in &x.0{self.observe(c,a);}}
 pub fn sample<C:CircuitContext>(&mut self,c:&mut C)->Fe{if !self.input.is_empty()||self.output.is_empty(){self.duplex(c);}self.output.pop().unwrap()}
 pub fn sample_ext<C:CircuitContext>(&mut self,c:&mut C)->Q{Q(std::array::from_fn(|_|self.sample(c)))}
 /// Biased sampler only; uniform query sampling remains separate.
 pub fn sample_bits<C:CircuitContext>(&mut self,c:&mut C,n:usize)->Vec<W>{assert!(n<=30);self.sample(c).0[..n].to_vec()}
 pub fn finalize<C:CircuitContext>(mut self,c:&mut C)->[Fe;8]{self.duplex(c);std::array::from_fn(|i|self.state[i].clone())}
}
