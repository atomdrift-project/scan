use super::fast_tree::FastTreeBackend;
use super::onnx_proto::{self, Attribute, FloatChunk, Graph, IntChunk, Node, TensorInit};

const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/cli-model.onnx");

fn fixture_graph() -> Graph<'static> {
    onnx_proto::parse_model(FIXTURE).expect("fixture parses")
}

fn tree_node<'a, 'b>(graph: &'a mut Graph<'b>) -> &'a mut Node<'b> {
    graph
        .nodes
        .iter_mut()
        .find(|node| node.op_type == "TreeEnsembleClassifier")
        .expect("fixture has a tree")
}

fn attribute<'a, 'b>(node: &'a mut Node<'b>, name: &str) -> &'a mut Attribute<'b> {
    node.attributes
        .iter_mut()
        .find(|attr| attr.name == name)
        .expect("fixture attribute")
}

fn set_ints(node: &mut Node<'_>, name: &str, ints: &[u64]) {
    attribute(node, name).ints = ints.iter().copied().map(IntChunk::Single).collect();
}

/// Minimal protobuf wire encoder for constructing ONNX test models without
/// external dependencies (mirrors `tests/fixtures/generate_cli_model.py`).
mod pb_encode {
    pub(super) fn varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    pub(super) fn tag_varint(field: u32, v: u64, out: &mut Vec<u8>) {
        varint(u64::from(field) << 3, out);
        varint(v, out);
    }

    pub(super) fn tag_fixed32(field: u32, v: f32, out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 5, out);
        out.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn tag_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 2, out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    pub(super) fn attr_ints(name: &str, ints: &[i64]) -> Vec<u8> {
        let mut packed = Vec::with_capacity(ints.len() * 2);
        for &v in ints {
            varint(v.cast_unsigned(), &mut packed);
        }
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 7, &mut attr);
        tag_bytes(8, &packed, &mut attr);
        attr
    }

    pub(super) fn attr_ints_unpacked(name: &str, ints: &[i64]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 7, &mut attr);
        for &v in ints {
            tag_varint(8, v.cast_unsigned(), &mut attr);
        }
        attr
    }

    pub(super) fn attr_floats(name: &str, floats: &[f32]) -> Vec<u8> {
        let mut packed = Vec::with_capacity(floats.len() * 4);
        for &v in floats {
            packed.extend_from_slice(&v.to_le_bytes());
        }
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 6, &mut attr);
        tag_bytes(7, &packed, &mut attr);
        attr
    }

    pub(super) fn attr_floats_unpacked(name: &str, floats: &[f32]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 6, &mut attr);
        for &v in floats {
            tag_fixed32(7, v, &mut attr);
        }
        attr
    }

    pub(super) fn attr_string(name: &str, value: &[u8]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_bytes(4, value, &mut attr);
        tag_varint(20, 3, &mut attr);
        attr
    }

    pub(super) fn attr_strings(name: &str, values: &[&[u8]]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 8, &mut attr);
        for v in values {
            tag_bytes(9, v, &mut attr);
        }
        attr
    }

    pub(super) fn value_info_tensor(name: &str, elem_type: u64, dims: &[i64]) -> Vec<u8> {
        let mut shape = Vec::new();
        for &d in dims {
            let mut dim = Vec::new();
            tag_varint(1, d.cast_unsigned(), &mut dim);
            tag_bytes(1, &dim, &mut shape);
        }
        let mut tensor = Vec::new();
        tag_varint(1, elem_type, &mut tensor);
        tag_bytes(2, &shape, &mut tensor);
        let mut ty = Vec::new();
        tag_bytes(1, &tensor, &mut ty);
        let mut vi = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut vi);
        tag_bytes(2, &ty, &mut vi);
        vi
    }

    pub(super) fn wrap_model(graph: &[u8]) -> Vec<u8> {
        let mut model = Vec::new();
        tag_varint(1, 8, &mut model);
        tag_bytes(2, b"test", &mut model);
        tag_bytes(7, graph, &mut model);
        model
    }
}

/// Build a synthetic LightGBM-style ONNX binary classifier (`BRANCH_LEQ`,
/// `LOGISTIC`, `base_values`, `nodes_hitrates`, `nodes_missing_value_tracks_true`,
/// and `Mul` by constant `1.0`).
fn build_synthetic_lgbm_onnx(n_trees: usize, depth: usize, n_features: usize) -> Vec<u8> {
    let nodes_per_tree = (1usize << (depth + 1)) - 1;
    let total_nodes = n_trees * nodes_per_tree;
    let leaves_per_tree = 1usize << depth;
    let total_leaves = n_trees * leaves_per_tree;

    let mut nodes_featureids = Vec::with_capacity(total_nodes);
    let mut nodes_nodeids = Vec::with_capacity(total_nodes);
    let mut nodes_treeids = Vec::with_capacity(total_nodes);
    let mut nodes_truenodeids = Vec::with_capacity(total_nodes);
    let mut nodes_falsenodeids = Vec::with_capacity(total_nodes);
    let mut nodes_values = Vec::with_capacity(total_nodes);
    let mut nodes_hitrates = Vec::with_capacity(total_nodes);
    let mut nodes_modes: Vec<&'static [u8]> = Vec::with_capacity(total_nodes);
    let mut nodes_missing = Vec::with_capacity(total_nodes);

    let mut class_nodeids = Vec::with_capacity(total_leaves);
    let mut class_treeids = Vec::with_capacity(total_leaves);
    let mut class_ids = Vec::with_capacity(total_leaves);
    let mut class_weights = Vec::with_capacity(total_leaves);

    let mut state = 0x1234_5678_9ABC_DEF0_u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let first_leaf = (1usize << depth) - 1;
    for t in 0..n_trees {
        for n in 0..nodes_per_tree {
            nodes_treeids.push(t as i64);
            nodes_nodeids.push(n as i64);
            nodes_hitrates.push(1.0);
            if n < first_leaf {
                let fid = next_u64() % (n_features as u64);
                let thresh = ((next_u64() % 10_000) as f32) / 100.0 - 50.0;
                nodes_featureids.push(fid.cast_signed());
                nodes_truenodeids.push((2 * n + 1) as i64);
                nodes_falsenodeids.push((2 * n + 2) as i64);
                nodes_values.push(thresh);
                nodes_modes.push(b"BRANCH_LEQ");
                nodes_missing.push((next_u64() & 1) as i64);
            } else {
                let w = ((next_u64() % 2000) as f32 - 1000.0) / 10_000.0;
                nodes_featureids.push(0);
                nodes_truenodeids.push(0);
                nodes_falsenodeids.push(0);
                nodes_values.push(0.0);
                nodes_modes.push(b"LEAF");
                nodes_missing.push(0);

                class_treeids.push(t as i64);
                class_nodeids.push(n as i64);
                class_ids.push(1);
                class_weights.push(w);
            }
        }
    }

    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"raw_probs", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    pb_encode::tag_bytes(7, b"ai.onnx.ml", &mut tree_node);
    for attr in [
        pb_encode::attr_floats("base_values", &[0.0, -0.35]),
        pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
        pb_encode::attr_ints("nodes_featureids", &nodes_featureids),
        pb_encode::attr_ints("nodes_nodeids", &nodes_nodeids),
        pb_encode::attr_ints("nodes_treeids", &nodes_treeids),
        pb_encode::attr_ints("nodes_truenodeids", &nodes_truenodeids),
        pb_encode::attr_ints("nodes_falsenodeids", &nodes_falsenodeids),
        pb_encode::attr_floats("nodes_values", &nodes_values),
        pb_encode::attr_floats("nodes_hitrates", &nodes_hitrates),
        pb_encode::attr_strings("nodes_modes", &nodes_modes),
        pb_encode::attr_ints("nodes_missing_value_tracks_true", &nodes_missing),
        pb_encode::attr_ints("class_nodeids", &class_nodeids),
        pb_encode::attr_ints("class_treeids", &class_treeids),
        pb_encode::attr_ints("class_ids", &class_ids),
        pb_encode::attr_floats("class_weights", &class_weights),
        pb_encode::attr_string("post_transform", b"LOGISTIC"),
    ] {
        pb_encode::tag_bytes(5, &attr, &mut tree_node);
    }

    let mut mul_node = Vec::new();
    pb_encode::tag_bytes(1, b"raw_probs", &mut mul_node);
    pb_encode::tag_bytes(1, b"one", &mut mul_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut mul_node);
    pb_encode::tag_bytes(4, b"Mul", &mut mul_node);

    let mut init_one = Vec::new();
    pb_encode::tag_varint(1, 1, &mut init_one);
    pb_encode::tag_varint(2, 1, &mut init_one);
    pb_encode::tag_bytes(8, b"one", &mut init_one);
    pb_encode::tag_bytes(9, &1.0f32.to_le_bytes(), &mut init_one);

    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(1, &mul_node, &mut graph);
    pb_encode::tag_bytes(2, b"synthetic-lgbm", &mut graph);
    pb_encode::tag_bytes(5, &init_one, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor("input", 1, &[1, n_features as i64]),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("label", 7, &[1]),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("probabilities", 1, &[1, 2]),
        &mut graph,
    );
    pb_encode::wrap_model(&graph)
}

#[test]
fn cli_fixture_loads_as_compact_and_scores_benign() {
    let model = FastTreeBackend::from_bytes(FIXTURE).expect("fixture loads");
    assert!(model.is_compact());
    assert_eq!(model.n_features, 1);
    assert_eq!(model.tree_count(), 1);
    for x in [-1.0, 0.0, 0.5, 1e9, f32::NAN] {
        assert_eq!(model.predict(&[x]).expect("predict"), 0.0);
        assert_eq!(model.predict_logit(&[x]).expect("logit"), f64::NEG_INFINITY);
    }
}

/// The 12-byte DFS pre-order compact kernel must match the general evaluator
/// bit-for-bit across random vectors, NaNs, ±0.0, infinities, and exact splits.
#[test]
fn compact_kernel_matches_general_kernel_bit_for_bit() {
    let bytes = build_synthetic_lgbm_onnx(64, 5, 128);
    let graph = onnx_proto::parse_model(&bytes).expect("parse");
    let compact = FastTreeBackend::from_graph(&graph).expect("compact");
    let general = FastTreeBackend::from_graph_general(&graph).expect("general");
    assert!(compact.is_compact());
    assert!(!general.is_compact());

    let mut state = 0xCAFE_BABE_DEAD_BEEF_u64;
    let mut next_f32 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        match state % 23 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            3 => -0.0,
            4 => 0.0,
            _ => ((state % 10_000) as f32) / 100.0 - 50.0,
        }
    };
    for _ in 0..100 {
        let x: Vec<f32> = (0..128).map(|_| next_f32()).collect();
        assert_eq!(
            compact.predict_logit(&x).expect("compact").to_bits(),
            general.predict_logit(&x).expect("general").to_bits(),
        );
        assert_eq!(
            compact.predict(&x).expect("compact").to_bits(),
            general.predict(&x).expect("general").to_bits(),
        );
    }
}

/// Unpacked proto2-style scalar arrays, out-of-order nodes/leaves, and
/// `nodes_missing_value_tracks_true` decode and evaluate accurately.
#[test]
fn unpacked_proto2_and_unsorted_nodes_evaluate_exact_margin() {
    // 2 trees, 2 features:
    //   tree 0: root (node 0) splits f0 <= 1.0 (nan -> true); true leaf (1) = +1.5, false leaf (2) = -0.5
    //   tree 1: root (node 0) splits f1 <= 2.0 (nan -> false); true leaf (1) = +0.25, false leaf (2) = +0.75
    // Encoded with nodes & leaves deliberately out of order and unpacked wire types.
    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    for attr in [
        pb_encode::attr_floats_unpacked("base_values", &[0.0, 0.5]),
        pb_encode::attr_ints_unpacked("classlabels_int64s", &[0, 1]),
        // Order: (t0,n0), (t0,n2), (t0,n1), (t1,n2), (t1,n0), (t1,n1)
        pb_encode::attr_ints_unpacked("nodes_treeids", &[0, 0, 0, 1, 1, 1]),
        pb_encode::attr_ints_unpacked("nodes_nodeids", &[0, 2, 1, 2, 0, 1]),
        pb_encode::attr_ints_unpacked("nodes_featureids", &[0, 0, 0, 0, 1, 0]),
        pb_encode::attr_ints_unpacked("nodes_truenodeids", &[1, 0, 0, 0, 1, 0]),
        pb_encode::attr_ints_unpacked("nodes_falsenodeids", &[2, 0, 0, 0, 2, 0]),
        pb_encode::attr_floats_unpacked("nodes_values", &[1.0, 0.0, 0.0, 0.0, 2.0, 0.0]),
        pb_encode::attr_strings(
            "nodes_modes",
            &[
                b"BRANCH_LEQ",
                b"LEAF",
                b"LEAF",
                b"LEAF",
                b"BRANCH_LEQ",
                b"LEAF",
            ],
        ),
        pb_encode::attr_ints_unpacked("nodes_missing_value_tracks_true", &[1, 0, 0, 0, 0, 0]),
        // Leaves out of order within trees, but starting at tree 0 and ending at tree 1.
        pb_encode::attr_ints_unpacked("class_treeids", &[0, 0, 1, 1]),
        pb_encode::attr_ints_unpacked("class_nodeids", &[2, 1, 2, 1]),
        pb_encode::attr_ints_unpacked("class_ids", &[1, 1, 1, 1]),
        pb_encode::attr_floats_unpacked("class_weights", &[-0.5, 1.5, 0.75, 0.25]),
        pb_encode::attr_string("post_transform", b"LOGISTIC"),
    ] {
        pb_encode::tag_bytes(5, &attr, &mut tree_node);
    }

    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor("input", 1, &[1, 2]),
        &mut graph,
    );
    let bytes = pb_encode::wrap_model(&graph);

    let model = FastTreeBackend::from_bytes(&bytes).expect("loads");
    assert!(model.is_compact());
    // f0=1.0 (<=1 -> +1.5), f1=2.0 (<=2 -> +0.25), base +0.5 => 2.25
    assert_eq!(model.predict_logit(&[1.0, 2.0]).expect("logit"), 2.25);
    // f0=1.1 (>1 -> -0.5), f1=2.1 (>2 -> +0.75), base +0.5 => 0.75
    assert_eq!(model.predict_logit(&[1.1, 2.1]).expect("logit"), 0.75);
    // f0=NaN (nan_is_true -> +1.5), f1=NaN (nan_is_false -> +0.75), base +0.5 => 2.75
    assert_eq!(
        model.predict_logit(&[f32::NAN, f32::NAN]).expect("logit"),
        2.75
    );
}

/// Non-`BRANCH_LEQ` modes and `SOFTMAX` run on the general kernel with exact
/// semantics.
#[test]
fn general_kernel_handles_softmax_and_non_leq_modes() {
    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    for attr in [
        pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
        pb_encode::attr_ints("nodes_treeids", &[0, 0, 0]),
        pb_encode::attr_ints("nodes_nodeids", &[0, 1, 2]),
        pb_encode::attr_ints("nodes_featureids", &[0, 0, 0]),
        pb_encode::attr_ints("nodes_truenodeids", &[1, 0, 0]),
        pb_encode::attr_ints("nodes_falsenodeids", &[2, 0, 0]),
        pb_encode::attr_floats("nodes_values", &[5.0, 0.0, 0.0]),
        pb_encode::attr_strings("nodes_modes", &[b"BRANCH_GT", b"LEAF", b"LEAF"]),
        pb_encode::attr_ints("class_treeids", &[0, 0, 0, 0]),
        pb_encode::attr_ints("class_nodeids", &[1, 1, 2, 2]),
        pb_encode::attr_ints("class_ids", &[0, 1, 0, 1]),
        pb_encode::attr_floats("class_weights", &[0.0, 2.0, 2.0, 0.0]),
        pb_encode::attr_string("post_transform", b"SOFTMAX"),
    ] {
        pb_encode::tag_bytes(5, &attr, &mut tree_node);
    }

    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor("input", 1, &[1, 1]),
        &mut graph,
    );
    let model = FastTreeBackend::from_bytes(&pb_encode::wrap_model(&graph)).expect("loads");
    assert!(!model.is_compact());

    // x = 6.0 > 5.0 -> scores [0.0, 2.0], softmax prob(1) = e^2 / (1 + e^2) = sigmoid(2.0).
    let p_hi = model.predict(&[6.0]).expect("hi");
    let expected_hi = (2.0f32.exp()) / (1.0 + 2.0f32.exp());
    assert!((p_hi - expected_hi).abs() < 1e-6);

    // x = 5.0 (not > 5.0) -> scores [2.0, 0.0], softmax prob(1) = 1 / (1 + e^2).
    let p_lo = model.predict(&[5.0]).expect("lo");
    let expected_lo = 1.0 / (1.0 + 2.0f32.exp());
    assert!((p_lo - expected_lo).abs() < 1e-6);
}

/// A branch that leads back to its own root would loop forever in
/// `predict`. Such a model is refused at load.
#[test]
fn a_cyclic_tree_is_refused() {
    let mut graph = fixture_graph();
    let node = tree_node(&mut graph);
    // Node 0 branches to node 1 (a leaf) and back to itself.
    set_ints(node, "nodes_featureids", &[0, 0]);
    set_ints(node, "nodes_nodeids", &[0, 1]);
    set_ints(node, "nodes_treeids", &[0, 0]);
    set_ints(node, "nodes_truenodeids", &[1, 0]);
    set_ints(node, "nodes_falsenodeids", &[0, 0]);
    attribute(node, "nodes_values").floats = vec![FloatChunk::Single(0.5), FloatChunk::Single(0.0)];
    attribute(node, "nodes_modes").strings = vec![b"BRANCH_LEQ", b"LEAF"];
    set_ints(node, "class_nodeids", &[1, 1]);
    let error = FastTreeBackend::from_graph(&graph).expect_err("cycle refused");
    assert!(error.to_string().contains("is not a tree"), "{error}");
}

/// A node that transforms the probabilities changes the answer, and the
/// evaluator would skip it. One on the label path does not.
#[test]
fn only_a_probability_transform_is_rejected() {
    let mut graph = fixture_graph();
    let probabilities = tree_node(&mut graph).outputs[1];
    let label = tree_node(&mut graph).outputs[0];
    graph.nodes.push(Node {
        op_type: "Cast",
        inputs: vec![label],
        outputs: vec!["label_cast"],
        attributes: Vec::new(),
    });
    FastTreeBackend::from_graph(&graph).expect("a label cast is harmless");
    graph.nodes.push(Node {
        op_type: "Scaler",
        inputs: vec![probabilities],
        outputs: vec!["scaled"],
        attributes: Vec::new(),
    });
    let error = FastTreeBackend::from_graph(&graph).expect_err("refused");
    assert!(error.to_string().contains("Scaler"), "{error}");
}

/// LightGBM's exporter multiplies the probabilities by a constant 1, which
/// changes nothing; a multiply by anything else (or external_data) fails.
#[test]
fn only_a_multiply_by_one_passes() {
    let with_init = |init: TensorInit<'static>| {
        let mut graph = fixture_graph();
        let probabilities = tree_node(&mut graph).outputs[1];
        graph.initializers.push(init);
        graph.nodes.push(Node {
            op_type: "Mul",
            inputs: vec![probabilities, "factor"],
            outputs: vec!["scaled"],
            attributes: Vec::new(),
        });
        FastTreeBackend::from_graph(&graph)
    };
    with_init(TensorInit {
        name: "factor",
        float_data: vec![FloatChunk::Single(1.0)],
        ..TensorInit::default()
    })
    .expect("a multiply by one is a pass-through");
    assert!(
        with_init(TensorInit {
            name: "factor",
            float_data: vec![FloatChunk::Single(2.0)],
            ..TensorInit::default()
        })
        .is_err()
    );
    assert!(
        with_init(TensorInit {
            name: "factor",
            float_data: vec![FloatChunk::Single(1.0)],
            has_external_data: true,
            ..TensorInit::default()
        })
        .is_err()
    );
}

/// An attribute the evaluator does not read is one it would not apply:
/// such a model is refused rather than scored without it.
#[test]
fn an_unknown_attribute_is_rejected() {
    let mut graph = fixture_graph();
    FastTreeBackend::from_graph(&graph).expect("the fixture is accepted");
    tree_node(&mut graph).attributes.push(Attribute {
        name: "base_values_as_tensor",
        ..Attribute::default()
    });
    let error = FastTreeBackend::from_graph(&graph).expect_err("refused");
    assert!(
        error.to_string().contains("base_values_as_tensor"),
        "{error}"
    );
}

/// Malformed protobuf payloads fail cleanly without panicking.
#[test]
fn malformed_protobuf_inputs_are_rejected() {
    // Empty file (no graph)
    assert!(FastTreeBackend::from_bytes(&[]).is_err());
    // Truncated fixture at every byte boundary up to 64 bytes
    for len in 1..FIXTURE.len().min(64) {
        let _ = FastTreeBackend::from_bytes(&FIXTURE[..len]);
    }
    // Invalid field number 0
    assert!(FastTreeBackend::from_bytes(&[0x00, 0x01]).is_err());
    // Unsupported wire type 6
    assert!(FastTreeBackend::from_bytes(&[(1 << 3) | 6]).is_err());
    // Overlong varint (>10 bytes)
    assert!(FastTreeBackend::from_bytes(&[0x80; 12]).is_err());
}

/// Installed real bundle sanity check (when SCAN_MODELS_DIR is set): every
/// shipped `.onnx` route loads cleanly via the compact kernel and agrees with
/// the general kernel.
#[test]
#[ignore = "needs SCAN_MODELS_DIR pointing at an installed model bundle"]
fn compact_and_general_agree_on_a_real_bundle() {
    let dir = crate::env::path(crate::env::SCAN_MODELS_DIR).expect("SCAN_MODELS_DIR");
    let models: Vec<_> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "onnx"))
        .collect();
    assert!(!models.is_empty(), "no .onnx under SCAN_MODELS_DIR");
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % 10_000) as f32 / 100.0 - 5.0
    };
    for entry in models {
        let bytes = std::fs::read(entry.path()).expect("read");
        let graph = onnx_proto::parse_model(&bytes).expect("parse");
        let compact = FastTreeBackend::from_graph(&graph).expect("compact");
        let general = FastTreeBackend::from_graph_general(&graph).expect("general");
        assert!(
            compact.is_compact(),
            "{} did not use compact kernel",
            entry.path().display()
        );
        for _ in 0..200 {
            let x: Vec<f32> = (0..compact.n_features).map(|_| next()).collect();
            assert_eq!(
                compact.predict_logit(&x).expect("compact").to_bits(),
                general.predict_logit(&x).expect("general").to_bits(),
                "{}: compact != general",
                entry.path().display()
            );
        }
    }
}
