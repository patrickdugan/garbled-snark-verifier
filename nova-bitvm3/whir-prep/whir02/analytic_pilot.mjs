// SPDX-License-Identifier: GPL-3.0-only
// Exact toy batching qualification and analytical gate model. Node.js, no dependencies.
// Frozen baseline: https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/1cbdad837d3e623eded5c93ca68d5656b8be63d2/integrations/bitvm3-nova/whir-bitvm/receipts/shz_3party_clearing_circuit.json
const BASELINE = {"fixed":6906789555,"read0":6838513531,"read1":6039173047,"witness":2529393824,"residual":1006495939,"total":23320365896};
function check(ok,msg){if(!ok)throw new Error(msg)}

function mod(x,p){return ((x%p)+p)%p}

function evalResidual(coeff,r,p){return coeff.reduceRight((v,c)=>mod(v*r+c,p),0)}

function vectors(p,n){let out=[];for(let i=0;i<p**n;i++){let x=i,a=[];for(let j=0;j<n;j++){a.push(x%p);x=Math.floor(x/p)}out.push(a)}return out}

function gateModel(base,openingFactor,residualFactor,addedGates=0){
  check(Number.isInteger(openingFactor)&&openingFactor>=1,"opening factor");
  check(Number.isInteger(residualFactor)&&residualFactor>=1,"residual factor");
  check(Number.isSafeInteger(addedGates)&&addedGates>=0,"added gates");
  const opening=base.fixed+base.read0+base.read1+base.witness;
  check(opening+base.residual===base.total,"baseline mismatch");
  const projected=Math.ceil(opening/openingFactor)+Math.ceil(base.residual/residualFactor)+addedGates;
  return {openingFactor,residualFactor,addedGates,projected,ratio:base.total/projected,ciphertext_bytes_at_16B:16*projected};
}

function experiment(){
 const p=7,m=4;
 const residuals=vectors(p,m).filter(v=>v.some(x=>x!==0));
 let worst=0,exact=0,hist={};
 for(const v of residuals){
   let count=0;
   for(let r=0;r<p;r++)if(evalResidual(v,r,p)===0)count++;
   check(count<=m-1,"degree bound failure");
   hist[count]=(hist[count]||0)+1;
   worst=Math.max(worst,count);
   if(count===m-1)exact++;
 }
 check(worst===3 && exact>0,"tightness");
 for(let r=0;r<p;r++)check(evalResidual([mod(-r,p),1,0,0],r,p)===0,"adaptive counterexample");
 const p2=5,m2=3;
 let independentCases=0;
 const weights=vectors(p2,m2);
 for(const v of weights.filter(v=>v.some(x=>x!==0))){
   let count=0;
   for(const w of weights)if(mod(v.reduce((s,x,i)=>s+x*w[i],0),p2)===0)count++;
   check(count===p2**(m2-1),"linear-combination exact probability");
   independentCases++;
 }
 return {power_batch:{p,m,residual_vectors:residuals.length,challenge_pairs:residuals.length*p,root_histogram:hist,max_roots:worst,tight_vectors:exact,adaptive_known_challenge_cancellations:p},independent_weights:{p:p2,m:m2,residual_vectors:independentCases,challenge_pairs:independentCases*weights.length,false_accept_probability:"1/5"}};
}

function run(base){
 const projections=[[1,1],[10,1],[20,1],[23,1],[50,1],[50,2],[100,3]].map(([a,b])=>gateModel(base,a,b));
 check(projections[0].projected===base.total,"baseline");
 check(projections[2].projected>2e9,"20x alone cannot reach 2B");
 check(projections[3].projected<2e9,"23x idealized projection");
 check(projections[4].projected>1e9,"residual floor");
 check(projections[5].projected<1e9,"joint optimization projection");
 return {schema:"whir-bitvm-02/analytic-pilot/v1",baseline:base,projections,batching:experiment(),scope:{production_whir_batched:false,proof_security_established:false,projection_measured:false}};
}
console.log(JSON.stringify(run(BASELINE),null,2));
