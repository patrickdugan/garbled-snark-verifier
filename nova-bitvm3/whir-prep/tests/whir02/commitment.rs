//! Qualification of the independent commitment prototype. No WHIR proof claim.
use super::*;
use whir_bitvm_prep::commitment_v2::{self as v2, NodeProfile};

type Digest32 = [u8; 32];
fn bytes_bits(bytes: &[u8]) -> Vec<bool> {
    bytes.iter().flat_map(|&b| (0..8).map(move |i| (b >> i) & 1 == 1)).collect()
}
fn native_leaf(row: &[u32]) -> Digest32 {
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(row.len() as u32).to_le_bytes());
    for x in row {
        frame.extend_from_slice(&x.to_le_bytes());
    }
    *blake3::hash(&frame).as_bytes()
}
fn native_node(l: &Digest32, r: &Digest32, profile: NodeProfile) -> Digest32 {
    let mut frame = Vec::new();
    if profile == NodeProfile::Tagged { frame.push(1); }
    frame.extend_from_slice(l);
    frame.extend_from_slice(r);
    *blake3::hash(&frame).as_bytes()
}
fn native_path(row: &[u32], index: usize, siblings: &[Digest32], profile: NodeProfile) -> Digest32 {
    let mut cur = native_leaf(row);
    for (i, sib) in siblings.iter().enumerate() {
        cur = if (index >> i) & 1 == 0 {
            native_node(&cur, sib, profile)
        } else {
            native_node(sib, &cur, profile)
        };
    }
    cur
}
fn path_input(row: &[u32], index: usize, siblings: &[Digest32], root: &Digest32) -> Vec<bool> {
    let mut inp = bits(row);
    inp.extend((0..siblings.len()).map(|i| (index >> i) & 1 == 1));
    for s in siblings { inp.extend(bytes_bits(s)); }
    inp.extend(bytes_bits(root));
    inp
}
fn path_circuit<C: CircuitContext>(c: &mut C, w: &[W], width: usize, depth: usize, profile: NodeProfile) -> Vec<W> {
    let split = width * 31;
    assert_eq!(w.len(), split + depth + 256 * (depth + 1));
    let row: Vec<Fe> = w[..split].chunks_exact(31).map(Fe::from_wires).collect();
    let index = &w[split..split + depth];
    let siblings: Vec<Vec<W>> = w[split + depth..split + depth + 256 * depth].chunks_exact(256).map(|x| x.to_vec()).collect();
    let root = &w[split + depth + 256 * depth..];
    vec![v2::verify_path(c, &row, index, &siblings, root, profile)]
}
#[test]
fn whir02_leaf_widths() {
    for width in [1usize, 8, 16, 32, 128, 256] {
        let row: Vec<u32> = (0..width).map(|i| ((i as u64 * 918273645 + 17) % P as u64) as u32).collect();
        let inp = bits(&row);
        let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(inp), CAP, |c, w| {
                let elems: Vec<Fe> = w.chunks_exact(31).map(Fe::from_wires).collect();
                let (mut digest, valid) = v2::leaf(c, &elems);
                digest.push(valid);
                digest
            });
        let mut expected = bytes_bits(&native_leaf(&row));
        expected.push(true);
        assert_eq!(result.output_value, expected);
        println!("WHIR02_LEAF width={} bytes={} gates={}", width, 5 + 4*width, result.gate_count.nonfree_gate_count());
    }
}
#[test]
fn whir02_node_profiles() {
    let l = *blake3::hash(b"left input").as_bytes();
    let r = *blake3::hash(b"right input").as_bytes();
    let input = [bytes_bits(&l), bytes_bits(&r)].concat();
    let mut counts = Vec::new();
    for profile in [NodeProfile::Tagged, NodeProfile::LengthSeparated] {
        let (out, exec, garble) = exec_and_garble(input.clone(),
            |c, w| v2::node(c, &w[..256], &w[256..], profile),
            |c, w| v2::node(c, &w[..256], &w[256..], profile),
            |c, w| v2::node(c, &w[..256], &w[256..], profile));
        assert_eq!(out, bytes_bits(&native_node(&l, &r, profile)));
        assert_eq!(exec, garble);
        assert_eq!(exec, count_garble_only(input.len(), |c, w| v2::node(c, &w[..256], &w[256..], profile)));
        counts.push(exec);
        println!("WHIR02_NODE profile={:?} gates={}", profile, exec);
    }
    assert!(counts[1] < counts[0], "one-block node should be cheaper");
    assert_ne!(native_node(&l, &r, NodeProfile::Tagged), native_node(&l, &r, NodeProfile::LengthSeparated));
}
#[test]
fn whir02_path_mutations() {
    let width = 8usize;
    let depth = 3usize;
    let row = vec![0, 1, 2, P - 1, 19, 42, 99, 123456789];
    let siblings: Vec<Digest32> = (0..depth).map(|i| *blake3::hash(&[i as u8, 81]).as_bytes()).collect();
    let index = 5usize;
    for profile in [NodeProfile::Tagged, NodeProfile::LengthSeparated] {
        let root = native_path(&row, index, &siblings, profile);
        let honest = path_input(&row, index, &siblings, &root);
        let (out, gates, cts) = exec_and_garble(honest.clone(),
            |c, w| path_circuit(c, w, width, depth, profile),
            |c, w| path_circuit(c, w, width, depth, profile),
            |c, w| path_circuit(c, w, width, depth, profile));
        assert_eq!(out, vec![true]);
        assert_eq!(gates, cts);
        assert_eq!(gates, count_garble_only(honest.len(), |c, w| path_circuit(c, w, width, depth, profile)));
        let mut rejects = 0;
        for bit in [0, width * 31, width * 31 + depth, honest.len() - 1] {
            let mut changed = honest.clone();
            changed[bit] = !changed[bit];
            let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(Plain(changed), CAP,
                    |c, w| path_circuit(c, w, width, depth, profile));
            assert_eq!(result.output_value, vec![false]);
            assert_eq!(result.gate_count.nonfree_gate_count(), gates);
            rejects += 1;
        }
        // Recompute the root over a noncanonical encoding to isolate the range check.
        let mut invalid_row = row.clone();
        invalid_row[0] = P;
        let invalid_root = native_path(&invalid_row, index, &siblings, profile);
        let invalid = path_input(&invalid_row, index, &siblings, &invalid_root);
        let (out, bad_gates, bad_cts) = exec_and_garble(invalid,
            |c, w| path_circuit(c, w, width, depth, profile),
            |c, w| path_circuit(c, w, width, depth, profile),
            |c, w| path_circuit(c, w, width, depth, profile));
        assert_eq!(out, vec![false]);
        assert_eq!(gates, bad_gates);
        assert_eq!(gates, bad_cts);
        rejects += 1;
        // Scheme identifier must be pinned outside the proof.
        let other = if profile == NodeProfile::Tagged { NodeProfile::LengthSeparated } else { NodeProfile::Tagged };
        let mismatch: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(Plain(honest), CAP,
                |c, w| path_circuit(c, w, width, depth, other));
        assert_eq!(mismatch.output_value, vec![false]);
        rejects += 1;
        println!("WHIR02_PATH profile={:?} width={} depth={} gates={} rejects={}", profile, width, depth, gates, rejects);
    }
}

#[test]
fn whir02_poseidon_control() {
    // Same 16 dynamic canonical field inputs; digest formats differ by scheme.
    let row: Vec<u32> = (0..16).map(|i| 17 + 11939 * i).collect();
    let input = bits(&row);
    let poseidon: StreamingResult<ExecuteMode, _, Vec<bool>> =
        CircuitBuilder::streaming_execute(Plain(input), CAP, |c, w| {
            let a: [Fe; 8] = std::array::from_fn(|i| Fe::from_wires(&w[i*31..(i+1)*31]));
            let b: [Fe; 8] = std::array::from_fn(|i| Fe::from_wires(&w[(i+8)*31..(i+9)*31]));
            poseidon::compress(c, &a, &b).iter().flat_map(|f| f.0.iter().copied()).collect()
        });
    println!("WHIR02_POSEIDON_NODE gates={}", poseidon.gate_count.nonfree_gate_count());
    assert_eq!(poseidon.output_value.len(), 248);
}
