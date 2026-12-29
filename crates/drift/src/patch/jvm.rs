//! Select instructions from a newly added JVM method for drift review.
//!
//! Decode only on demand, for a class with corroborating diff evidence. The
//! constant pool supplies names, but only invoke instructions count as calls.

use std::collections::HashMap;

const MAX_CLASS_BYTES: usize = 512 * 1024;
const MAX_CONSTANTS: usize = 16 * 1024;
const MAX_METHODS: usize = 1024;
const MAX_EXCERPT_BYTES: usize = 1_400;

#[derive(Clone, Copy)]
enum Constant<'a> {
    Utf8(&'a str, usize),
    Class(u16),
    String(u16),
    Method(u16, u16, bool),
    Name(u16),
    Other,
}

struct Reader<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self { rest, offset: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        self.offset += n;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn attributes(&mut self) -> Option<impl Iterator<Item = Option<(u16, &'a [u8])>>> {
        let count = self.u16()?;
        Some((0..count).map(|_| {
            let name = self.u16()?;
            let size = usize::try_from(self.u32()?).ok()?;
            Some((name, self.take(size)?))
        }))
    }
}

struct Class<'a> {
    pool: Vec<Constant<'a>>,
    methods: Vec<Method<'a>>,
}

struct Method<'a> {
    name: &'a str,
    descriptor: &'a str,
    code: Option<&'a [u8]>,
}

impl<'a> Class<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_CLASS_BYTES {
            return None;
        }
        let mut r = Reader::new(bytes);
        if r.u32()? != 0xcafe_babe {
            return None;
        }
        r.take(4)?;
        let count = usize::from(r.u16()?);
        if count == 0 || count > MAX_CONSTANTS || count > r.rest.len() + 1 {
            return None;
        }
        let mut class = Self {
            pool: Vec::with_capacity(count),
            methods: Vec::new(),
        };
        class.pool.push(Constant::Other);
        while class.pool.len() < count {
            let entry = match r.u8()? {
                1 => {
                    let len = usize::from(r.u16()?);
                    let offset = r.offset;
                    std::str::from_utf8(r.take(len)?)
                        .map_or(Constant::Other, |value| Constant::Utf8(value, offset))
                }
                3 | 4 | 9 | 17 | 18 => {
                    r.take(4)?;
                    Constant::Other
                }
                5 | 6 => {
                    r.take(8)?;
                    class.pool.push(Constant::Other);
                    if class.pool.len() >= count {
                        return None;
                    }
                    Constant::Other
                }
                7 => Constant::Class(r.u16()?),
                8 => Constant::String(r.u16()?),
                tag @ (10 | 11) => Constant::Method(r.u16()?, r.u16()?, tag == 11),
                12 => {
                    let name = r.u16()?;
                    r.take(2)?;
                    Constant::Name(name)
                }
                15 => {
                    r.take(3)?;
                    Constant::Other
                }
                16 | 19 | 20 => {
                    r.take(2)?;
                    Constant::Other
                }
                _ => return None,
            };
            class.pool.push(entry);
        }
        r.take(6)?;
        let interfaces = usize::from(r.u16()?);
        r.take(interfaces * 2)?;
        for _ in 0..r.u16()? {
            r.take(6)?;
            for entry in r.attributes()? {
                entry?;
            }
        }
        let methods = usize::from(r.u16()?);
        if methods > MAX_METHODS {
            return None;
        }
        for _ in 0..methods {
            r.take(2)?;
            let (name, _) = class.utf8(r.u16()?)?;
            let (descriptor, _) = class.utf8(r.u16()?)?;
            let mut code = None;
            for attribute in r.attributes()? {
                let (key, contents) = attribute?;
                if class.utf8(key)?.0 == "Code" {
                    if code.is_some() {
                        return None;
                    }
                    code = Some(code_bytes(contents)?);
                }
            }
            class.methods.push(Method {
                name,
                descriptor,
                code,
            });
        }
        for attribute in r.attributes()? {
            attribute?;
        }
        r.rest.is_empty().then_some(class)
    }

    fn utf8(&self, key: u16) -> Option<(&'a str, usize)> {
        match self.pool.get(usize::from(key))? {
            Constant::Utf8(text, offset) => Some((text, *offset)),
            _ => None,
        }
    }

    fn method_ref(&self, key: u16, opcode: u8) -> Option<(&'a str, &'a str, usize)> {
        let Constant::Method(owner, member, interface) = *self.pool.get(usize::from(key))? else {
            return None;
        };
        if (opcode == 0xb9 && !interface) || (opcode == 0xb6 && interface) {
            return None;
        }
        let Constant::Class(owner) = *self.pool.get(usize::from(owner))? else {
            return None;
        };
        let Constant::Name(name) = *self.pool.get(usize::from(member))? else {
            return None;
        };
        let (name, offset) = self.utf8(name)?;
        Some((self.utf8(owner)?.0, name, offset))
    }

    fn literal(&self, key: u16) -> Option<&'a str> {
        let Constant::String(key) = *self.pool.get(usize::from(key))? else {
            return None;
        };
        let literal = self.utf8(key)?.0;
        (literal.len() <= 100 && !literal.chars().any(char::is_control)).then_some(literal)
    }

    fn cited_methods(&self, evidence: &[Vec<[usize; 2]>]) -> Vec<Vec<usize>> {
        let mut names = HashMap::new();
        for &entry in &self.pool {
            let Constant::Method(_, member, _) = entry else {
                continue;
            };
            if let Some(Constant::Name(name)) = self.pool.get(usize::from(member))
                && let Some((_, offset)) = self.utf8(*name)
            {
                // A name shared by several references is not an exact anchor.
                names
                    .entry(offset)
                    .and_modify(|unique| *unique = false)
                    .or_insert(true);
            }
        }
        evidence
            .iter()
            .filter_map(|spans| {
                let mut cited = Vec::new();
                for &[offset, len] in spans {
                    if len == 0 {
                        continue;
                    }
                    match names.get(&offset) {
                        Some(true) => cited.push(offset),
                        Some(false) => return None,
                        None => {}
                    }
                }
                cited.sort_unstable();
                cited.dedup();
                (cited.len() >= 2).then_some(cited)
            })
            .collect()
    }
}

fn code_bytes(contents: &[u8]) -> Option<&[u8]> {
    let mut r = Reader::new(contents);
    r.take(4)?;
    let length = usize::try_from(r.u32()?).ok()?;
    if length == 0 || length > usize::from(u16::MAX) {
        return None;
    }
    let code = r.take(length)?;
    let exceptions = usize::from(r.u16()?);
    r.take(exceptions * 8)?;
    for attribute in r.attributes()? {
        attribute?;
    }
    r.rest.is_empty().then_some(code)
}

fn instruction_width(code: &[u8], pc: usize) -> Option<usize> {
    let op = *code.get(pc)?;
    Some(match op {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11
        | 0x13
        | 0x14
        | 0x84
        | 0x99..=0xa8
        | 0xb2..=0xb8
        | 0xbb
        | 0xbd
        | 0xc0
        | 0xc1
        | 0xc6
        | 0xc7 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0xc4 => match code.get(pc + 1)? {
            0x15..=0x19 | 0x36..=0x3a | 0xa9 => 4,
            0x84 => 6,
            _ => return None,
        },
        0xaa | 0xab => {
            let frame = (pc + 4) & !3;
            let word = |at| {
                Some(i32::from_be_bytes(
                    code.get(at..)?.first_chunk::<4>().copied()?,
                ))
            };
            let (header, entries, entry_size) = if op == 0xaa {
                let count = i64::from(word(frame + 8)?) - i64::from(word(frame + 4)?) + 1;
                if count <= 0 {
                    return None;
                }
                (12, usize::try_from(count).ok()?, 4)
            } else {
                (8, usize::try_from(word(frame + 4)?).ok()?, 8)
            };
            (frame - pc)
                .checked_add(header)?
                .checked_add(entries.checked_mul(entry_size)?)?
        }
        0x00..=0xc9 => 1,
        _ => return None,
    })
}

/// An added method containing every cited call of one scanner finding, with
/// at least two distinct unambiguous calls. Return complete bounded excerpts.
pub(super) fn added_method(
    before: Option<&[u8]>,
    after: &[u8],
    evidence: &[Vec<[usize; 2]>],
) -> Option<String> {
    let old = match before {
        Some(bytes) => Some(Class::parse(bytes)?),
        None => None,
    };
    let new = Class::parse(after)?;
    let cited = new.cited_methods(evidence);
    if cited.is_empty() {
        return None;
    }
    new.methods
        .iter()
        .filter(|method| {
            old.as_ref().is_none_or(|old| {
                !old.methods
                    .iter()
                    .any(|other| other.name == method.name && other.descriptor == method.descriptor)
            })
        })
        .find_map(|method| method_excerpt(&new, method, &cited))
}

fn method_excerpt(class: &Class<'_>, method: &Method<'_>, cited: &[Vec<usize>]) -> Option<String> {
    use std::fmt::Write as _;

    let code = method.code?;
    if method.name.len() + method.descriptor.len() > 120
        || method
            .name
            .chars()
            .chain(method.descriptor.chars())
            .any(char::is_control)
    {
        return None;
    }
    let mut text = format!(
        "+ JVM method {}{} (selected instructions)\n",
        method.name, method.descriptor
    );
    let mut anchors = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        let width = instruction_width(code, pc)?;
        let instruction = code.get(pc..pc.checked_add(width)?)?;
        let op = instruction[0];
        match op {
            0xb6..=0xb9 => {
                let key = u16::from_be_bytes(instruction[1..3].try_into().ok()?);
                if op == 0xb9 && (instruction[3] == 0 || instruction[4] != 0) {
                    return None;
                }
                let (class, name, offset) = class.method_ref(key, op)?;
                if class.len() + name.len() > 120
                    || class.chars().chain(name.chars()).any(char::is_control)
                {
                    return None;
                }
                if !anchors.contains(&offset) {
                    anchors.push(offset);
                }
                writeln!(text, "+ {pc} invoke {}.{name}", class.replace('/', ".")).ok()?;
            }
            0x12..=0x13 => {
                let key = if op == 0x12 {
                    u16::from(instruction[1])
                } else {
                    u16::from_be_bytes(instruction[1..3].try_into().ok()?)
                };
                if let Some(literal) = class.literal(key) {
                    writeln!(text, "+ {pc} load {literal:?}").ok()?;
                }
            }
            0x19 | 0x2a..=0x2d => {
                let local = if op == 0x19 {
                    instruction[1]
                } else {
                    op - 0x2a
                };
                writeln!(text, "+ {pc} load local {local}").ok()?;
            }
            0x3a | 0x4b..=0x4e => {
                let local = if op == 0x3a {
                    instruction[1]
                } else {
                    op - 0x4b
                };
                writeln!(text, "+ {pc} store local {local}").ok()?;
            }
            0x99..=0xa7 | 0xc6 | 0xc7 => {
                let relative = isize::from(i16::from_be_bytes(instruction[1..3].try_into().ok()?));
                let target = pc
                    .checked_add_signed(relative)
                    .filter(|target| *target < code.len())?;
                let label = match op {
                    0xa7 => "jump",
                    0xc6 => "if null",
                    0xc7 => "if nonnull",
                    _ => "conditional branch",
                };
                writeln!(text, "+ {pc} {label} to {target}").ok()?;
            }
            0xac..=0xb1 => writeln!(text, "+ {pc} return").ok()?,
            _ => {}
        }
        if text.len() > MAX_EXCERPT_BYTES {
            return None;
        }
        pc += width;
    }
    cited
        .iter()
        .any(|finding| finding.iter().all(|offset| anchors.contains(offset)))
        .then_some(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn word(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend(value.to_be_bytes());
    }

    fn utf8(bytes: &mut Vec<u8>, name: &[u8]) -> usize {
        bytes.push(1);
        word(bytes, u16::try_from(name.len()).unwrap());
        let offset = bytes.len();
        bytes.extend(name);
        offset
    }

    fn class_file(methods: &[&[u8]]) -> (Vec<u8>, Vec<[usize; 2]>) {
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        let methods_count = u16::try_from(methods.len()).unwrap();
        word(&mut bytes, 18 + methods_count);
        utf8(&mut bytes, b"Sample"); // 1
        bytes.extend([7, 0, 1]); // 2
        utf8(&mut bytes, b"java/lang/Object"); // 3
        bytes.extend([7, 0, 3]); // 4
        utf8(&mut bytes, b"Code"); // 5
        utf8(&mut bytes, b"()V"); // 6
        utf8(&mut bytes, b"example/Library"); // 7
        bytes.extend([7, 0, 7]); // 8
        let first = utf8(&mut bytes, b"first"); // 9
        bytes.extend([12, 0, 9, 0, 6]); // 10
        bytes.extend([10, 0, 8, 0, 10]); // 11
        let second = utf8(&mut bytes, b"second"); // 12
        bytes.extend([12, 0, 12, 0, 6]); // 13
        bytes.extend([10, 0, 8, 0, 13]); // 14
        let third = utf8(&mut bytes, b"third"); // 15
        bytes.extend([12, 0, 15, 0, 6]); // 16
        bytes.extend([10, 0, 8, 0, 16]); // 17
        for i in 0..methods_count {
            utf8(&mut bytes, format!("method{i}").as_bytes());
        }
        for field in [0x21, 2, 4, 0, 0, methods_count] {
            word(&mut bytes, field);
        }
        for (i, code) in (0..).zip(methods) {
            for field in [0x09, 18 + i, 6, 1, 5] {
                word(&mut bytes, field);
            }
            let len = u32::try_from(code.len()).unwrap();
            bytes.extend((len + 12).to_be_bytes());
            bytes.extend([0, 1, 0, 0]);
            bytes.extend(len.to_be_bytes());
            bytes.extend_from_slice(code);
            bytes.extend([0, 0, 0, 0]);
        }
        bytes.extend([0, 0]);
        (bytes, vec![[first, 5], [second, 6], [third, 5]])
    }

    #[test]
    fn requires_two_cited_calls_in_the_same_added_method() {
        let code = &[0xb8, 0, 11, 0xb8, 0, 14, 0xb1];
        let (class, mut spans) = class_file(&[code]);
        spans.truncate(2);
        let excerpt = added_method(None, &class, std::slice::from_ref(&spans)).unwrap();
        assert!(excerpt.contains("invoke example.Library.first"));
        assert!(excerpt.contains("invoke example.Library.second"));
        assert!(added_method(None, &class, &[vec![spans[0]], vec![spans[1]]]).is_none());
        assert!(added_method(Some(&class), &class, &[spans]).is_none());

        let (split, spans) = class_file(&[code, &[0xb8, 0, 17, 0xb1]]);
        assert!(added_method(None, &split, &[spans]).is_none());
    }

    #[test]
    fn operands_and_unused_pool_entries_are_not_calls() {
        // In the sipush operand, 0xb8 is data and cannot begin an invoke.
        let (class, mut spans) = class_file(&[&[0x11, 0xb8, 0, 0x57, 0xb8, 0, 14, 0xb1]]);
        spans.truncate(2);
        assert!(added_method(None, &class, &[spans]).is_none());
        let (class, spans) = class_file(&[&[0xb8, 0, 11, 0xb8, 0]]);
        assert!(added_method(None, &class, std::slice::from_ref(&spans)).is_none());
        for end in 0..class.len() {
            assert!(added_method(None, &class[..end], std::slice::from_ref(&spans)).is_none());
        }
    }

    #[test]
    fn skips_variable_width_switch_and_wide_operands() {
        let mut switch = vec![0x00, 0xaa, 0, 0];
        switch.extend(0i32.to_be_bytes()); // default
        switch.extend(3i32.to_be_bytes()); // low
        switch.extend(4i32.to_be_bytes()); // high
        switch.extend([0, 0, 0, 0, 0, 0, 0xb8, 0]);
        assert_eq!(instruction_width(&switch, 1), Some(23));
        switch[12..16].copy_from_slice(&2i32.to_be_bytes());
        assert_eq!(instruction_width(&switch, 1), None);
        assert_eq!(instruction_width(&[0xc4, 0x84, 0, 1, 0, 0], 0), Some(6));
        assert_eq!(instruction_width(&[0xc4, 0xb8, 0, 1], 0), None);
    }
}
