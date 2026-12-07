# WHIR-BITVM-02: commitment and batch-qualification pilot

Status: research-only. The production Spartan-WHIR verifier is unchanged. The baseline is WHIR-BITVM-01 at 8798bfdf0f127ee98c3dc7c0718c4a48342e124e. The settlement receipt is pinned at zk-rusto-no-bitcoino 1cbdad837d3e623eded5c93ca68d5656b8be63d2, and the native sharding baseline is e70044ae9a7bc3058a0dedd13a62f8f5c5404269. SHZ stays MIT; this verifier pilot stays GPL-3.0-only.

## Executable qualifications

* `src/commitment_v2.rs`: independent circuit prototype with canonical KoalaBear field encoding, full 32-byte BLAKE3 digests, fixed-width/depth authentication paths and fail-closed range/root checks. Two distinct scheme IDs are required for tagged and length-separated nodes. Both use leaf frame 0x00 || u32le(width) || canonical u32le elements. Tagged nodes hash 0x01 || left || right (65 bytes); length-separated nodes hash left || right (64 bytes, disjoint from leaf frame lengths 5+4w). Width, height, padding, row order, tree count, commitment scheme and authenticated expected root must be fixed by the statement. Neither encoding is a drop-in replacement for Plonky3's Poseidon2 MMCS.
* `tests/whir02/commitment.rs`: native crate comparison, widths 1/8/16/32/128/256, dynamic node gate counts, Poseidon control, ExecuteMode/GarbleMode/EvaluateMode parity and emitted ciphertext count, path mutations (row, index, sibling, root, noncanonical field with recomputed root, scheme mismatch).
* `whir02/analytic_pilot.mjs`: executable exact toy finite-field batching check and projection. Replay with Node.js and compare to the retained receipt.
* `cargo test --locked --manifest-path nova-bitvm3/whir-prep/Cargo.toml --test gadgets whir02_ -- --nocapture --test-threads=1` from repository root. This runs the small circuit qualification, not a SPARK proof.

## Quantitative gates

The recorded 23,320,365,896 non-free gates split into 22,313,869,957 opening gates and 1,006,495,939 residual gates. A 20x opening-only reduction yields 2,122,189,437 gates. An idealized 50x opening and 2x residual reduction yields 949,525,370 gates before new batching/framing overhead. Require a measured whole-verifier count, including every check, before advancing. The ciphertext-byte column assumes one 16-byte ciphertext per non-free gate, excludes labels, framing, other storage and cut-and-choose replication, and is not a network benchmark.

## Batched SPARK design gate

The exhaustive pilot checks two identities for nonzero residual vectors fixed before the verifier challenge. Power batching with one uniform challenge r tests sum_i r^i e_i = 0, with at most (m-1)/|F| false acceptance; independent uniform coefficients give 1/|F|. Adaptive residuals chosen after the challenge can cancel for every challenge. These are algebraic identities, not a PCS security theorem. A real design must bind all fixed/read/witness commitments, claims, dimensions, evaluation points, protocol and statement ID before challenge derivation; use independent challenges or prove a reduction for a shared challenge. Same-point linearity does not justify combining openings at distinct points, different domains or different reduction schedules. Preserve the SPARK memory/product checks and prove the complete reduction to the WHIR opening relation. Account for extension-field sampling, challenge bias, union across rounds, Fiat-Shamir and query/completeness failure separately. Derive parameters from the new protocol.

## Next implementation milestones

1. Pass the isolated Rust qualification and publish measured gate counts. Retain any parity failure.
2. Implement native byte-digest MMCS in a research-only Plonky3 adapter. Specify exact leaf/node and multi-matrix framing, index/path shape, canonical encoding, protocol version and digest-to-transcript encoding; use a separate verifier key and statement ID. Port pruned multi-openings and compare exact roots, proof serialization and transcript challenges; retain Poseidon control.
3. Rebuild a small DirectSparse control proof under the new commitment. Check native/circuit/garbled accept and reject. Then qualify synthetic SPARK. Count the complete gate budget including residual checks and added batching operations.
4. Prototype a GPU-resident sumcheck/fold path on the existing SHZ CUDA branch, with CPU parity for each round, transfer accounting, peak allocated VRAM and end-to-end timing. GPU access is required for measured performance.
5. Connect authenticated shard manifests to the verified circuit. Pin VKs externally, bind ordered indices, coverage, initial/final states, totals, journal and row commitments, reject omissions/reordering/duplication/substitution and exercise data availability and Bitcoin dispute liveness. Enforce aggregate memory limits with host/process-tree telemetry. No 6 GiB claim from a per-process cap.
6. Establish security for the new protocol: classical and quantum soundness, collision and preimage assumptions, cut-and-choose failure, signature/nullifier authorization, custody and Bitcoin spend conditions. A 256-bit digest does not by itself establish 128-bit quantum collision security. The present BLAKE3 gadget is 32-byte output only. Do not claim PQ security, zero knowledge, recursion, full garbling, Bitcoin enforcement or end-to-end acceleration from this pilot.

No production proof verifier is switched to BLAKE3; no actual WHIR openings have been batched; the target gate counts are projections. Native/sharded prover, full garbling and Bitcoin regtest are separate evidence gates.
