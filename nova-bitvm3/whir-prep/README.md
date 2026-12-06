# WHIR-BITVM-01: Transparent Spartan-WHIR Verifier on BitVM3

Complete transparent **Spartan-WHIR** (DirectSparse + SPARK) verifier implemented over the existing BitVM3 M12/M14 garbled-circuit architecture (`CircuitContext`), eliminating elliptic-curve commitments, pairings, and Groth16 wrappers from the proof-verification path.

- **Upstream pins**: `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3`, `Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0`
- **Lightninger PQ-05 source**: `patrickdugan/SatsHedgeZero@29f99b2d0ce03258ecdad1a1ca5ae59277fd2712` (`research/pq_proof_runtime`)
- **Field / Extension / Hash**: KoalaBear (`P = 2^31 - 2^24 + 1`), QuinticTrinomial (`X^5 + X^2 - 1`), Poseidon2 widths `16` and `24`
- **License**: `GPL-3.0-only` (strict process boundary with MIT `SatsHedgeZero`)

## Key Results Summary

- **Control Verifier (Pinned Statement)**: **`49,679,709`** non-free gates — **below the 50M "exceptional" target**, **`15.95×`** smaller than M14's `792,546,673` non-free gates.
- **Control Verifier (DynamicInput + StatementDigest)**: **`52,006,551`** non-free gates == **`52,006,551`** garbled ciphertexts (**`15.24×`** smaller than M14, `2.18×` smaller than Phase 2 baseline, exact 1:1 `ExecuteMode == GarbleMode` parity, 18/18 control + 7/7 multi-round PoW mutations rejected).
- **Lightninger PQ-05 (116-bit Classical `JohnsonBound` SPARK)**: full in-circuit `ExecuteMode` acceptance on **`rows-1-gc`** (`20.19B` non-free, `6.44×` smaller than DirectSparse matrix-closing LB `130.02B`, 2/2 mutations rejected), **`rows-2`** (`23.32B`), and **`rows-4`** (`23.32B`, only `+0.034%` over 2 rows for 3× more constraints/nonzeros!), all below **`4.75 GiB`** peak working set (`< 6 GiB` cap).
- **BitVM3 Enforcement & Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest**: full cut-and-choose (`n=4, f=1`, `AesCcrGateHasher`, `Sha256LabelCommitHasher`), streaming Blake3 + chunked SHA-256 Merkle ciphertext commitment, 279-wire dynamic statement publication, equivocation `Delta` recovery, 4/4 real local gate disputes, honest accept & malicious reject streaming garbling, and 4 confirmed 3-leaf Taproot regtest transactions (`798 vB` total graph) + 4/4 negative mempool rejections.
- **Lean 4.19 Formal Verification**: 6 modules ([`formal/WhirBitvmFormal/`](formal/WhirBitvmFormal/)), **40/40 theorems axiom-audited** with `0 sorry` and standard axioms only.

## Directory Index

| Path | Purpose |
|---|---|
| [`REPORT.md`](REPORT.md) | Complete quantitative research report, M14 comparison, capability matrix, assumptions, and unresolved bottlenecks |
| [`ledger.json`](ledger.json) | Machine-readable Phase 1–6 milestone ledger |
| [`src/`](src/) | Base field (`fast_field.rs`), quintic (`quintic.rs`), Poseidon2 (`poseidon.rs`), canonical codec (`codec.rs`), query sampler (`query_sampler.rs`), Merkle multiproof (`merkle_multi.rs`), DirectSparse verifier (`verifier.rs`), SPARK verifier (`spark_verifier.rs`), BitVM3 enforcement (`bitvm3.rs`) |
| [`tests/`](tests/) | Phase 1 gadgets, Phase 2/3 verifier & optimizations, Phase 4 SPARK & PQ-05, Phase 5 BitVM3 enforcement |
| [`scripts/regtest_whir_dispute.py`](scripts/regtest_whir_dispute.py) | Zero-dependency Python BIP-340/341/342 Bitcoin Core regtest dispute harness |
| [`formal/`](formal/) | Lean 4.19 formal verification project (`lake build && lake env lean AxiomAudit.lean`) |
| [`receipts/`](receipts/) | Machine-readable JSON verification receipts for Phases 1–6 |
| [`fixtures/`](fixtures/) | Archived 215-event trace, control proof/VK, PQ-05 DirectSparse 1-row and SPARK 1/2/4-row proof bundles |

## Quick Verification Commands

```sh
# Full non-ignored Rust verification suite (Phases 1, 2, 3, synthetic SPARK, Phase 5 BitVM3 garbled; <=4 threads, <2 GiB RAM)
RAYON_NUM_THREADS=4 cargo test --manifest-path nova-bitvm3/whir-prep/Cargo.toml --release --locked -j 4 -- --test-threads=2

# Full Lightninger PQ-05 1/2/4-row 116-bit JohnsonBound SPARK circuit verification (~2.6h sequential, <4.75 GiB RAM)
RAYON_NUM_THREADS=4 cargo test --manifest-path nova-bitvm3/whir-prep/Cargo.toml --release --locked -j 4 --test spark_verifier_tests pq05_lightninger_spark_full_circuit_verification_and_direct_sparse_comparison -- --ignored --nocapture

# Live Bitcoin Core regtest enforcement anchored to phase5_bitvm_garbled.json
python3 nova-bitvm3/whir-prep/scripts/regtest_whir_dispute.py --bitcoind /path/to/bitcoind --garbled-receipt nova-bitvm3/whir-prep/receipts/phase5_bitvm_garbled.json --out-receipt nova-bitvm3/whir-prep/receipts/phase5_bitvm_regtest.json

# Lean 4.19 formal verification & axiom audit (6 modules, 40 theorems)
cd nova-bitvm3/whir-prep/formal && lake build && lake env lean AxiomAudit.lean
```
