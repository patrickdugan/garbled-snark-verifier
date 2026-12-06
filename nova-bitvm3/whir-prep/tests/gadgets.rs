use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,EncodeInput,ExecuteMode,StreamingResult}};
use m14_circuit::field::{Fe,P};
use p3_field::{PrimeCharacteristicRing,PrimeField32,BasedVectorSpace,extension::QuinticTrinomialExtensionField};
use p3_koala_bear::{KoalaBear as KB,default_koalabear_poseidon2_16,default_koalabear_poseidon2_24};
use p3_symmetric::Permutation;
use whir_bitvm_prep::{quintic::{self as q,Q},poseidon,sumcheck};
type EF=QuinticTrinomialExtensionField<KB>;
struct Plain(Vec<bool>);
impl CircuitInput for Plain{
 type WireRepr=Vec<WireId>;
 fn allocate(&self,mut issue:impl FnMut()->WireId)->Self::WireRepr{(0..self.0.len()).map(|_|issue()).collect()}
 fn collect_wire_ids(w:&Self::WireRepr)->Vec<WireId>{w.clone()}
}
impl EncodeInput<ExecuteMode> for Plain{fn encode(&self,w:&Self::WireRepr,mode:&mut ExecuteMode){for(id,v)in w.iter().zip(&self.0){mode.feed_wire(*id,*v);}}}
fn bits(x:&[u32])->Vec<bool>{x.iter().flat_map(|&x|(0..31).map(move|i|(x>>i)&1==1)).collect()}
fn decode(x:&[bool])->Vec<u32>{x.chunks_exact(31).map(|s|s.iter().enumerate().map(|(i,&b)|(b as u32)<<i).sum()).collect()}
fn native(x:[u32;5])->EF{EF::new(x.map(KB::from_u32))}
fn coeff(x:EF)->Vec<u32>{x.as_basis_coefficients_slice().iter().map(|x|x.as_canonical_u32()).collect()}
#[test]fn quintic_matches_p3(){
 for(a,b)in[([0;5],[P-1;5]),([P-1;5],[P-1;5]),([1,2,3,4,5],[6,7,8,9,10]),([0,0,0,0,1],[0,0,0,0,1])]{
 for school in[true,false]{let r:StreamingResult<ExecuteMode,_,Vec<bool>>=CircuitBuilder::streaming_execute(Plain(bits(&[a,b].concat())),1<<22,|c,w|{let a=Q::from_wires(&w[..155]);let b=Q::from_wires(&w[155..]);if school{q::mul_school(c,&a,&b).flatten()}else{q::mul(c,&a,&b).flatten()}});
 assert_eq!(decode(&r.output_value),coeff(native(a)*native(b)));eprintln!("school={school} nonfree={}",r.gate_count.nonfree_gate_count());}}
}
#[test]fn poseidon_matches_p3(){
 for width in[16,24]{for xs in[vec![0;width],vec![P-1;width],(0..width as u32).collect()]{
 let expected=if width==16{let a:[KB;16]=std::array::from_fn(|i|KB::from_u32(xs[i]));default_koalabear_poseidon2_16().permute(a).iter().map(|x|x.as_canonical_u32()).collect::<Vec<_>>()}else{let a:[KB;24]=std::array::from_fn(|i|KB::from_u32(xs[i]));default_koalabear_poseidon2_24().permute(a).iter().map(|x|x.as_canonical_u32()).collect::<Vec<_>>()};
 let r:StreamingResult<ExecuteMode,_,Vec<bool>>=CircuitBuilder::streaming_execute(Plain(bits(&xs)),1<<22,|c,w|{let mut s:Vec<Fe>=w.chunks_exact(31).map(Fe::from_wires).collect();poseidon::permute(c,&mut s);s.into_iter().flat_map(|x|x.0).collect::<Vec<_>>()});
 assert_eq!(decode(&r.output_value),expected);eprintln!("width={width} nonfree={}",r.gate_count.nonfree_gate_count());}}
}
#[test]fn compact_rounds(){
 let a=native([1,2,3,4,5]);let b=native([6,7,8,9,10]);let d=native([11,12,13,14,15]);let e=native([16,17,18,19,20]);let x=native([21,22,23,24,25]);
 for degree in[2,3]{let eval=|z:EF|a+b*z+d*z*z+if degree==3{e*z*z*z}else{EF::ZERO};
 let claim=eval(EF::ZERO)+eval(EF::ONE);let mut values=vec![claim,eval(EF::ZERO),eval(EF::from_u32(2))];if degree==3{values.push(eval(EF::from_u32(3)));}values.push(x);
 let raw:Vec<u32>=values.into_iter().flat_map(coeff).collect();
 let r:StreamingResult<ExecuteMode,_,Vec<bool>>=CircuitBuilder::streaming_execute(Plain(bits(&raw)),1<<22,|c,w|{let v:Vec<Q>=w.chunks_exact(155).map(Q::from_wires).collect();sumcheck::spartan(c,&v[0],&v[1..v.len()-1],v.last().unwrap()).flatten()});
 assert_eq!(decode(&r.output_value),coeff(eval(x)));}
}
