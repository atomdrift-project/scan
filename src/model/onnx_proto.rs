//! Minimal, zero-dependency protobuf wire reader for ONNX
//! `TreeEnsembleClassifier` models.
//!
//! Only decodes the small subset of `onnx.proto` fields that
//! [`super::fast_tree::FastTreeBackend`] inspects (`ModelProto.graph`,
//! `GraphProto.{node, initializer, input}`, `NodeProto`, `AttributeProto`,
//! `TensorProto`, and tensor input shapes). Every other field is skipped on the
//! wire without allocation, and `external_data` is never resolved.

use anyhow::{Context, Result};

/// A parsed ONNX `GraphProto`, borrowing strings and packed arrays directly
/// from the model file bytes.
#[derive(Debug, Default)]
pub(super) struct Graph<'a> {
    pub(super) nodes: Vec<Node<'a>>,
    pub(super) initializers: Vec<TensorInit<'a>>,
    pub(super) inputs: Vec<ValueInfo<'a>>,
    pub(super) outputs: Vec<&'a str>,
}

#[derive(Debug, Default)]
pub(super) struct Node<'a> {
    pub(super) inputs: Vec<&'a str>,
    pub(super) outputs: Vec<&'a str>,
    pub(super) op_type: &'a str,
    pub(super) attributes: Vec<Attribute<'a>>,
}

#[derive(Debug, Default)]
pub(super) struct Attribute<'a> {
    pub(super) name: &'a str,
    pub(super) s: Option<&'a [u8]>,
    pub(super) floats: Vec<FloatChunk<'a>>,
    pub(super) ints: Vec<IntChunk<'a>>,
    pub(super) strings: Vec<&'a [u8]>,
}

#[derive(Debug, Default)]
pub(super) struct TensorInit<'a> {
    pub(super) name: &'a str,
    pub(super) data_type: i32,
    pub(super) dims: Vec<IntChunk<'a>>,
    pub(super) float_data: Vec<FloatChunk<'a>>,
    pub(super) raw_data: &'a [u8],
    pub(super) has_external_data: bool,
}

#[derive(Debug, Default)]
pub(super) struct ValueInfo<'a> {
    pub(super) name: &'a str,
    pub(super) has_type: bool,
    pub(super) has_tensor_type: bool,
    pub(super) elem_type: i32,
    pub(super) shape: Option<Vec<Dim<'a>>>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Dim<'a> {
    Value(i64),
    Param(&'a str),
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum IntChunk<'a> {
    Packed(&'a [u8]),
    Single(u64),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum FloatChunk<'a> {
    Packed(&'a [u8]),
    Single(f32),
}

/// Parse an ONNX `ModelProto` and return its `GraphProto`.
pub(super) fn parse_model(bytes: &[u8]) -> Result<Graph<'_>> {
    let mut cursor = Cursor(bytes);
    let mut graph = Graph::default();
    let mut has_graph = false;
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (7, WIRE_LEN) => {
                has_graph = true;
                parse_graph(cursor.read_bytes()?, &mut graph)?;
            }
            (7, _) => anyhow::bail!("unexpected wire type {wire} for ModelProto.graph"),
            _ => cursor.skip_field(wire)?,
        }
    }
    if !has_graph {
        anyhow::bail!("ONNX model has no graph");
    }
    Ok(graph)
}

/// Decode `IntChunk`s directly into `u32`, rejecting negative or out-of-range
/// values. When `expected` is given, the length is checked against the wire
/// upper bound before allocating so corrupt files cannot trigger huge reserves.
pub(super) fn decode_u32s(
    chunks: &[IntChunk<'_>],
    name: &str,
    expected: Option<usize>,
) -> Result<Vec<u32>> {
    let cap = if let Some(exp) = expected {
        let upper = int_chunks_upper_bound(chunks);
        anyhow::ensure!(
            upper >= exp,
            "attribute {name} has at most {upper} values < expected {exp}"
        );
        exp
    } else {
        0
    };
    let mut out = Vec::with_capacity(cap);
    for &chunk in chunks {
        match chunk {
            IntChunk::Single(raw) => out.push(raw_to_u32(raw, name)?),
            IntChunk::Packed(bytes) => {
                let mut cur = Cursor(bytes);
                while !cur.is_empty() {
                    out.push(raw_to_u32(cur.read_varint()?, name)?);
                }
            }
        }
    }
    if let Some(exp) = expected {
        anyhow::ensure!(
            out.len() == exp,
            "attribute {name} length {} != expected {exp}",
            out.len()
        );
    }
    Ok(out)
}

/// Decode `IntChunk`s into `i64` (used for small fields like tensor dims).
pub(super) fn decode_i64s(chunks: &[IntChunk<'_>]) -> Result<Vec<i64>> {
    let mut out = Vec::new();
    for &chunk in chunks {
        match chunk {
            IntChunk::Single(raw) => out.push(raw_to_i64(raw)),
            IntChunk::Packed(bytes) => {
                let mut cur = Cursor(bytes);
                while !cur.is_empty() {
                    out.push(raw_to_i64(cur.read_varint()?));
                }
            }
        }
    }
    Ok(out)
}

/// Decode `IntChunk`s directly into `Vec<bool>` (`value != 0`) with an exact
/// length requirement.
pub(super) fn decode_bools_exact(
    chunks: &[IntChunk<'_>],
    name: &str,
    expected: usize,
) -> Result<Vec<bool>> {
    let upper = int_chunks_upper_bound(chunks);
    anyhow::ensure!(
        upper >= expected,
        "attribute {name} has at most {upper} values < expected {expected}"
    );
    let mut out = Vec::with_capacity(expected);
    for &chunk in chunks {
        match chunk {
            IntChunk::Single(raw) => out.push(raw != 0),
            IntChunk::Packed(bytes) => {
                let mut cur = Cursor(bytes);
                while !cur.is_empty() {
                    out.push(cur.read_varint()? != 0);
                }
            }
        }
    }
    anyhow::ensure!(
        out.len() == expected,
        "attribute {name} length {} != expected {expected}",
        out.len()
    );
    Ok(out)
}

/// Count integer entries in `chunks` without allocating.
pub(super) fn count_ints(chunks: &[IntChunk<'_>]) -> Result<usize> {
    let mut count = 0usize;
    for &chunk in chunks {
        match chunk {
            IntChunk::Single(_) => count += 1,
            IntChunk::Packed(bytes) => {
                let mut cur = Cursor(bytes);
                while !cur.is_empty() {
                    let _ = cur.read_varint()?;
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

/// Decode `FloatChunk`s into `Vec<f32>` in a single exact-sized allocation.
pub(super) fn decode_f32s(
    chunks: &[FloatChunk<'_>],
    name: &str,
    expected: Option<usize>,
) -> Result<Vec<f32>> {
    let mut total = 0usize;
    for &chunk in chunks {
        match chunk {
            FloatChunk::Single(_) => total += 1,
            FloatChunk::Packed(bytes) => {
                anyhow::ensure!(
                    bytes.len().is_multiple_of(4),
                    "attribute {name} has misaligned packed float length {}",
                    bytes.len()
                );
                total += bytes.len() / 4;
            }
        }
    }
    if let Some(exp) = expected {
        anyhow::ensure!(
            total == exp,
            "attribute {name} length {total} != expected {exp}"
        );
    }
    let mut out = Vec::with_capacity(total);
    for &chunk in chunks {
        match chunk {
            FloatChunk::Single(v) => out.push(v),
            FloatChunk::Packed(bytes) => {
                for &word in bytes.as_chunks::<4>().0 {
                    out.push(f32::from_le_bytes(word));
                }
            }
        }
    }
    Ok(out)
}

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    fn read_varint(&mut self) -> Result<u64> {
        let Some(&first) = self.0.first() else {
            anyhow::bail!("truncated protobuf varint");
        };
        if first < 0x80 {
            self.0 = &self.0[1..];
            return Ok(u64::from(first));
        }
        let mut value = u64::from(first & 0x7f);
        let mut shift = 7u32;
        self.0 = &self.0[1..];
        loop {
            let Some(&byte) = self.0.first() else {
                anyhow::bail!("truncated protobuf varint");
            };
            self.0 = &self.0[1..];
            if shift == 63 && byte > 1 {
                anyhow::bail!("malformed protobuf varint overflow");
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    #[inline]
    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let tag = u32::try_from(self.read_varint()?).context("protobuf tag overflow")?;
        let field = tag >> 3;
        anyhow::ensure!(field != 0, "invalid protobuf field number 0");
        let wire = (tag & 7) as u8;
        Ok((field, wire))
    }

    #[inline]
    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?).context("protobuf length exceeds usize")?;
        let Some((head, tail)) = self.0.split_at_checked(len) else {
            anyhow::bail!("truncated protobuf length-delimited field");
        };
        self.0 = tail;
        Ok(head)
    }

    #[inline]
    fn read_str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.read_bytes()?).context("protobuf string is not valid UTF-8")
    }

    #[inline]
    fn read_f32(&mut self) -> Result<f32> {
        let Some((head, tail)) = self.0.split_at_checked(4) else {
            anyhow::bail!("truncated protobuf fixed32");
        };
        self.0 = tail;
        Ok(f32::from_le_bytes([head[0], head[1], head[2], head[3]]))
    }

    fn skip_field(&mut self, wire: u8) -> Result<()> {
        match wire {
            WIRE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_I64 => {
                self.0 = self
                    .0
                    .get(8..)
                    .ok_or_else(|| anyhow::anyhow!("truncated protobuf fixed64"))?;
                Ok(())
            }
            WIRE_LEN => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WIRE_I32 => {
                self.0 = self
                    .0
                    .get(4..)
                    .ok_or_else(|| anyhow::anyhow!("truncated protobuf fixed32"))?;
                Ok(())
            }
            other => anyhow::bail!("unsupported protobuf wire type {other}"),
        }
    }
}

fn int_chunks_upper_bound(chunks: &[IntChunk<'_>]) -> usize {
    chunks
        .iter()
        .map(|chunk| match chunk {
            IntChunk::Single(_) => 1,
            IntChunk::Packed(bytes) => bytes.len(),
        })
        .fold(0usize, usize::saturating_add)
}

#[inline]
const fn raw_to_i64(raw: u64) -> i64 {
    i64::from_ne_bytes(raw.to_ne_bytes())
}

#[inline]
fn raw_to_u32(raw: u64, name: &str) -> Result<u32> {
    if let Ok(value) = u32::try_from(raw) {
        return Ok(value);
    }
    let signed = raw_to_i64(raw);
    if signed < 0 {
        anyhow::bail!("attribute {name} has negative value {signed}");
    }
    anyhow::bail!("attribute {name} value {raw} exceeds compact u32 capacity")
}

fn parse_graph<'a>(bytes: &'a [u8], graph: &mut Graph<'a>) -> Result<()> {
    let mut cursor = Cursor(bytes);
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => graph.nodes.push(parse_node(cursor.read_bytes()?)?),
            (5, WIRE_LEN) => graph
                .initializers
                .push(parse_tensor_init(cursor.read_bytes()?)?),
            (11, WIRE_LEN) => graph.inputs.push(parse_value_info(cursor.read_bytes()?)?),
            (12, WIRE_LEN) => graph
                .outputs
                .push(parse_value_info_name(cursor.read_bytes()?)?),
            (1 | 5 | 11 | 12, _) => anyhow::bail!("unexpected wire type {wire} in GraphProto"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(())
}

fn parse_value_info_name(bytes: &[u8]) -> Result<&str> {
    let mut cursor = Cursor(bytes);
    let mut name = "";
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => name = cursor.read_str()?,
            (1, _) => anyhow::bail!("unexpected wire type {wire} in ValueInfoProto.name"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(name)
}

fn parse_node<'a>(bytes: &'a [u8]) -> Result<Node<'a>> {
    let mut cursor = Cursor(bytes);
    let mut node = Node::default();
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => node.inputs.push(cursor.read_str()?),
            (2, WIRE_LEN) => node.outputs.push(cursor.read_str()?),
            (4, WIRE_LEN) => node.op_type = cursor.read_str()?,
            (5, WIRE_LEN) => node.attributes.push(parse_attribute(cursor.read_bytes()?)?),
            (1 | 2 | 4 | 5, _) => anyhow::bail!("unexpected wire type {wire} in NodeProto"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(node)
}

fn parse_attribute<'a>(bytes: &'a [u8]) -> Result<Attribute<'a>> {
    let mut cursor = Cursor(bytes);
    let mut attr = Attribute::default();
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => attr.name = cursor.read_str()?,
            (4, WIRE_LEN) => attr.s = Some(cursor.read_bytes()?),
            (7, WIRE_LEN) => attr.floats.push(FloatChunk::Packed(cursor.read_bytes()?)),
            (7, WIRE_I32) => attr.floats.push(FloatChunk::Single(cursor.read_f32()?)),
            (8, WIRE_LEN) => attr.ints.push(IntChunk::Packed(cursor.read_bytes()?)),
            (8, WIRE_VARINT) => attr.ints.push(IntChunk::Single(cursor.read_varint()?)),
            (9, WIRE_LEN) => attr.strings.push(cursor.read_bytes()?),
            (1 | 4 | 7 | 8 | 9, _) => {
                anyhow::bail!("unexpected wire type {wire} in AttributeProto")
            }
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(attr)
}

fn parse_tensor_init<'a>(bytes: &'a [u8]) -> Result<TensorInit<'a>> {
    let mut cursor = Cursor(bytes);
    let mut tensor = TensorInit::default();
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => tensor.dims.push(IntChunk::Packed(cursor.read_bytes()?)),
            (1, WIRE_VARINT) => tensor.dims.push(IntChunk::Single(cursor.read_varint()?)),
            (2, WIRE_VARINT) => {
                tensor.data_type = i32::try_from(raw_to_i64(cursor.read_varint()?))
                    .context("TensorProto.data_type out of i32 range")?;
            }
            (4, WIRE_LEN) => tensor
                .float_data
                .push(FloatChunk::Packed(cursor.read_bytes()?)),
            (4, WIRE_I32) => tensor
                .float_data
                .push(FloatChunk::Single(cursor.read_f32()?)),
            (8, WIRE_LEN) => tensor.name = cursor.read_str()?,
            (9, WIRE_LEN) => tensor.raw_data = cursor.read_bytes()?,
            (13, WIRE_LEN) => {
                tensor.has_external_data = true;
                let _ = cursor.read_bytes()?;
            }
            (14, WIRE_VARINT) => {
                if cursor.read_varint()? != 0 {
                    tensor.has_external_data = true;
                }
            }
            (1 | 2 | 4 | 8 | 9 | 13 | 14, _) => {
                anyhow::bail!("unexpected wire type {wire} in TensorProto")
            }
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(tensor)
}

fn parse_value_info<'a>(bytes: &'a [u8]) -> Result<ValueInfo<'a>> {
    let mut cursor = Cursor(bytes);
    let mut info = ValueInfo::default();
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => info.name = cursor.read_str()?,
            (2, WIRE_LEN) => {
                info.has_type = true;
                parse_type_proto(cursor.read_bytes()?, &mut info)?;
            }
            (1 | 2, _) => anyhow::bail!("unexpected wire type {wire} in ValueInfoProto"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(info)
}

fn parse_type_proto<'a>(bytes: &'a [u8], info: &mut ValueInfo<'a>) -> Result<()> {
    let mut cursor = Cursor(bytes);
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => {
                info.has_tensor_type = true;
                parse_tensor_type(cursor.read_bytes()?, info)?;
            }
            (1, _) => anyhow::bail!("unexpected wire type {wire} in TypeProto.tensor_type"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(())
}

fn parse_tensor_type<'a>(bytes: &'a [u8], info: &mut ValueInfo<'a>) -> Result<()> {
    let mut cursor = Cursor(bytes);
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_VARINT) => {
                info.elem_type = i32::try_from(raw_to_i64(cursor.read_varint()?))
                    .context("TypeProto.Tensor.elem_type out of i32 range")?;
            }
            (2, WIRE_LEN) => {
                let dims = info.shape.get_or_insert_with(Vec::new);
                parse_shape(cursor.read_bytes()?, dims)?;
            }
            (1 | 2, _) => anyhow::bail!("unexpected wire type {wire} in TypeProto.Tensor"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(())
}

fn parse_shape<'a>(bytes: &'a [u8], dims: &mut Vec<Dim<'a>>) -> Result<()> {
    let mut cursor = Cursor(bytes);
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => dims.push(parse_dim(cursor.read_bytes()?)?),
            (1, _) => anyhow::bail!("unexpected wire type {wire} in TensorShapeProto.dim"),
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(())
}

fn parse_dim<'a>(bytes: &'a [u8]) -> Result<Dim<'a>> {
    let mut cursor = Cursor(bytes);
    let mut dim = Dim::Unknown;
    while !cursor.is_empty() {
        let (field, wire) = cursor.read_tag()?;
        match (field, wire) {
            (1, WIRE_VARINT) => dim = Dim::Value(raw_to_i64(cursor.read_varint()?)),
            (2, WIRE_LEN) => dim = Dim::Param(cursor.read_str()?),
            (1 | 2, _) => {
                anyhow::bail!("unexpected wire type {wire} in TensorShapeProto.Dimension")
            }
            _ => cursor.skip_field(wire)?,
        }
    }
    Ok(dim)
}
