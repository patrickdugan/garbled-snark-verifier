use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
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

#[test]
fn transcript_matches_pinned_p3(){
 use p3_challenger::{CanObserve,CanSample,CanFinalizeDigest,DuplexChallenger};
 let xs:Vec<u32>=(0..18).map(|i|((i+1)*1234567)%P).collect();
 let mut native=DuplexChallenger::<KB,_,16,8>::new(default_koalabear_poseidon2_16());
 let mut expected=Vec::new();
 for &x in &xs[..7]{native.observe(KB::from_u32(x));}
 for _ in 0..10{let x:KB=native.sample();expected.push(x.as_canonical_u32());}
 for &x in &xs[7..]{native.observe(KB::from_u32(x));}
 for _ in 0..5{let x:KB=native.sample();expected.push(x.as_canonical_u32());}
 expected.extend(native.finalize().iter().map(|x|x.as_canonical_u32()));
 let r:StreamingResult<ExecuteMode,_,Vec<bool>>=CircuitBuilder::streaming_execute(Plain(bits(&xs)),1<<22,|c,w|{
   let v:Vec<Fe>=w.chunks_exact(31).map(Fe::from_wires).collect();
   let mut tr=poseidon::Challenger::new();let mut out=Vec::new();
   for x in &v[..7]{tr.observe(c,x);}
   for _ in 0..10{out.extend(tr.sample(c).0);}
   for x in &v[7..]{tr.observe(c,x);}
   for _ in 0..5{out.extend(tr.sample(c).0);}
   for x in tr.finalize(c){out.extend(x.0);}
   out
 });
 assert_eq!(decode(&r.output_value),expected);
 eprintln!("transcript nonfree={}",r.gate_count.nonfree_gate_count());
}
#[test]
fn leaf_and_node_match_pinned_p3(){
 use p3_symmetric::{CryptographicHasher,PseudoCompressionFunction,PaddingFreeSponge,TruncatedPermutation};
 let xs:Vec<u32>=(0..19).map(|i|i+7).collect();
 let hash=PaddingFreeSponge::<_,24,16,8>::new(default_koalabear_poseidon2_24());
 let a:[KB;8]=hash.hash_iter(xs.iter().copied().map(KB::from_u32));
 let b:[KB;8]=std::array::from_fn(|i|KB::from_u32(i as u32+101));
 let comp=TruncatedPermutation::<_,2,8,16>::new(default_koalabear_poseidon2_16());
 let want=comp.compress([a,b]);
 let input:Vec<u32>=xs.iter().copied().chain(b.iter().map(|x|x.as_canonical_u32())).collect();
 let r:StreamingResult<ExecuteMode,_,Vec<bool>>=CircuitBuilder::streaming_execute(Plain(bits(&input)),1<<22,|c,w|{
   let v:Vec<Fe>=w.chunks_exact(31).map(Fe::from_wires).collect();
   let a=poseidon::leaf(c,&v[..19]);let b:[Fe;8]=std::array::from_fn(|i|v[19+i].clone());
   poseidon::compress(c,&a,&b).into_iter().flat_map(|x|x.0).collect::<Vec<_>>()
 });
 assert_eq!(decode(&r.output_value),want.iter().map(|x|x.as_canonical_u32()).collect::<Vec<_>>());
}
