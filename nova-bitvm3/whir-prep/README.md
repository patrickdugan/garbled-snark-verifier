# WHIR BitVM prep

Base f80c364fad9a0d0000426c2f208de03708e6e268. Target Spartan-WHIR 14d6da4211eda59e65cfd0af5e2dcd89d523edc3 / P3 458ef546a251ab4d9d73c453d24a414334786ca0. PQ-05 fixture: https://github.com/patrickdugan/SatsHedgeZero/tree/29f99b2d0ce03258ecdad1a1ca5ae59277fd2712/research/pq_proof_runtime

Reuse M12/M14 CircuitContext and optimized base field. New quintic (15-product and 25-product versions), compact Spartan and WHIR round arithmetic, Poseidon2 widths 16/24, fixed-length leaf/node and length-bound duplex. The archived trace diagnostic is separate from cryptographic verification. Rust tests are written against pinned P3 but not compiled or run by the author. All full verifier, garbling, and Bitcoin acceptance flags are false.

## Gates
1. Compile and run cargo test --manifest-path nova-bitvm3/whir-prep/Cargo.toml --release -j 4. Resolve compiler/API errors and commit lockfile. Compare native/circuit random vectors, canonical checks, leaf/node, transcript including zero/partial/full blocks, proof-of-work, sample order and finalization. Count non-free gates in execute and actual streaming garbler; compare 15- and 25-product variants.
2. Regenerate fresh upstream control proof/key and trace; retain archive divergence as separate receipt. 80-bit classical no-ZK DirectSparse control is not a production profile. Use exact independently pinned public input and key. Implement strict fixed-shape proof parser with canonical checks and exact consumption.
3. Complete Spartan outer/inner sumcheck, terminal identities and matrix closing, WHIR OOD, fold, Merkle multiproof, terminal polynomial, query sampling and grinding. All challenges derived inside circuit. Uniform sampler needs exact rejection threshold and bounded resampling with explicit fail-closed semantics and completeness accounting. Current biased sampler must not replace uniform sampling. Trace values may only diagnose, never supply trusted challenges.
4. Differential proof acceptance with fresh positives and all section mutations. Then benchmark PQ-05 one-row DirectSparse vs SPARK (new profile needs new proof/key). PQ-05 one-row direct key is 73 MB; proof 485287 bytes; signatures and nullifiers external. No numeric PQ security claim: audit QROM and digest security.
5. Stream garbling and integrate circuit-wide label commitments, correct garbling/input binding, authenticated challenge index, full funding/dispute graph and timeout/data withholding checks. Measure ciphertexts, memory, vbytes, fees. Core regtest only. Existing Taproot signatures/custody remain classical.

CPU only, 4 threads, hard 6 GiB runtime cap (separate from CI build). Keep GPL code here, separate process boundary for MIT SatsHedgeZero. Review upstream licensing before distribution.
