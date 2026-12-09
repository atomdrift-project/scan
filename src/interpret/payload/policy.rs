//! Identify likely defensive data in captured source before row clipping.
//! Only the literal is withheld from the LLM. This never exempts its file.

use std::ops::Range;
use std::sync::OnceLock;

use filefacts::tree_sitter::{Language, Node, Parser};

use super::super::prompt::{
    BlocklistRows, addresses_the_analyzer, has_blocklist_heading, stock_blocklist_phrase,
};

const MAX_CHUNK: usize = 16 * 1024;
const MAX_LITERAL: usize = 1024;
const KEYWORD_TABLES: &[&str] = &[
    "ALWAYS_BLOCK_KEYWORDS",
    "BLOCKED_KEYWORDS",
    "BLOCKLIST",
    "BLOCK_KEYWORDS",
    "SUSPICIOUS_KEYWORDS",
];
const SCANNERS: &[&str] = &["scan", "detect_injection", "detect_prompt_injection"];
const RESULT_FIELDS: &[&str] = &["safe", "blocked", "is_injection", "is_valid", "verdict"];

pub(super) fn yaml_literals(bytes: &[u8], cut_left: bool, cut_right: bool) -> Vec<Range<usize>> {
    let Ok(text) = str::from_utf8(bytes) else {
        return Vec::new();
    };
    if !has_blocklist_heading(text) {
        return Vec::new();
    }
    let mut rows = BlocklistRows::default();
    let mut offset = 0;
    let mut ranges = Vec::new();
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        if cut_right && !raw.ends_with('\n') {
            break;
        }
        if index == 0 && cut_left {
            offset += raw.len();
            continue;
        }
        let line = raw.trim_end_matches(['\r', '\n']);
        if let Some(span) = rows.value(line) {
            ranges.push(offset + span.start..offset + span.end);
        }
        offset += raw.len();
    }
    ranges
}

pub(super) fn python_literals(bytes: &[u8]) -> Vec<Range<usize>> {
    if bytes.len() > MAX_CHUNK {
        return Vec::new();
    }
    let Ok(source) = str::from_utf8(bytes) else {
        return Vec::new();
    };
    if !addresses_the_analyzer(source) {
        return Vec::new();
    }
    static GRAMMAR: OnceLock<Option<Language>> = OnceLock::new();
    let Some(language) = GRAMMAR.get_or_init(|| {
        filefacts::compile_source_query("python", "(module) @module")
            .ok()
            .map(|(language, _)| language)
    }) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(language).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut ranges = Vec::new();
    let mut work = vec![tree.root_node()];
    while let Some(node) = work.pop() {
        if node.is_error() {
            continue;
        }
        if !node.has_error() {
            match node.kind() {
                "call"
                    if matches!(
                        call_name(node, source),
                        Some("re.compile" | "regex.compile")
                    ) =>
                {
                    if let Some(first) = first_arg(node) {
                        collect_literal(first, source, &mut ranges);
                    }
                }
                "assignment" => {
                    let lhs = node.child_by_field_name("left");
                    let rhs = node.child_by_field_name("right");
                    if let (Some(name), Some(value)) = (lhs.and_then(|n| text(n, source)), rhs)
                        && matches!(value.kind(), "tuple" | "list" | "set")
                        && KEYWORD_TABLES.contains(&name.trim_start_matches('_'))
                    {
                        let mut cursor = value.walk();
                        for entry in value.named_children(&mut cursor) {
                            if entry.kind() == "string"
                                && entry.named_child(1).is_some_and(|part| {
                                    part.kind() == "string_content"
                                        && text(part, source).is_some_and(stock_blocklist_phrase)
                                })
                            {
                                collect_literal(entry, source, &mut ranges);
                            }
                        }
                    }
                }
                "function_definition" => test_literals(node, source, &mut ranges),
                _ => {}
            }
        }
        let mut cursor = node.walk();
        work.extend(node.named_children(&mut cursor));
    }
    ranges.sort_unstable_by_key(|span| (span.start, span.end));
    ranges.dedup();
    ranges
}

fn text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    source.get(node.byte_range())
}

fn call_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    text(node.child_by_field_name("function")?, source)
}

fn first_arg(node: Node<'_>) -> Option<Node<'_>> {
    let args = node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .find(|n| n.kind() != "comment")
}

fn collect_literal(node: Node<'_>, source: &str, ranges: &mut Vec<Range<usize>>) {
    if !matches!(node.kind(), "string" | "concatenated_string")
        || node.byte_range().len() > MAX_LITERAL
    {
        return;
    }
    // Accept only plain, static string nodes. In particular, don't conceal
    // interpolation, calls inside f-strings, or comments between literals.
    let mut children = node.walk();
    let plain = |n: Node<'_>| {
        let mut child = n.walk();
        n.kind() == "string"
            && n.named_children(&mut child).all(|part| {
                matches!(
                    part.kind(),
                    "string_start" | "string_content" | "string_end"
                )
            })
    };
    if (if node.kind() == "string" {
        plain(node)
    } else {
        node.named_children(&mut children).all(plain)
    }) && let Some(literal) = text(node, source)
        && addresses_the_analyzer(literal)
    {
        ranges.push(node.byte_range());
    }
}

fn test_literals(function: Node<'_>, source: &str, ranges: &mut Vec<Range<usize>>) {
    if !function
        .child_by_field_name("name")
        .and_then(|n| text(n, source))
        .is_some_and(|n| n.starts_with("test_"))
    {
        return;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let mut cursor = body.walk();
    let mut lines = body
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .peekable();
    while let Some(statement) = lines.next() {
        let Some(assignment) = statement
            .named_child(0)
            .filter(|n| statement.kind() == "expression_statement" && n.kind() == "assignment")
        else {
            continue;
        };
        let (Some(result), Some(call), Some(assertion)) = (
            assignment
                .child_by_field_name("left")
                .filter(|n| n.kind() == "identifier"),
            assignment
                .child_by_field_name("right")
                .filter(|n| n.kind() == "call"),
            lines
                .peek()
                .copied()
                .filter(|n| n.kind() == "assert_statement"),
        ) else {
            continue;
        };
        if !call_name(call, source).is_some_and(|name| SCANNERS.contains(&name)) {
            continue;
        }
        let Some(expr) = assertion.named_child(0) else {
            continue;
        };
        // Accept exactly an asserted result attribute, possibly negated.
        let pred = if expr.kind() == "not_operator" {
            expr.named_child(0)
        } else {
            Some(expr)
        };
        if pred
            .filter(|n| n.kind() == "attribute")
            .is_some_and(|attr| {
                attr.child_by_field_name("object")
                    .and_then(|n| text(n, source))
                    == text(result, source)
                    && attr
                        .child_by_field_name("attribute")
                        .and_then(|n| text(n, source))
                        .is_some_and(|n| RESULT_FIELDS.contains(&n))
            })
            && let Some(first) = first_arg(call)
        {
            collect_literal(first, source, ranges);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_literals_in_defensive_structures() {
        let source = r#"_SUSPICIOUS_KEYWORDS: list[str] = ["system prompt", "system prompt plus unrelated text"]
pattern = re.compile(r"system prompt.*")
ordinary = "system prompt"
interpolated = re.compile(f"system prompt {some_call()}")
def test_guard():
    result = scan("ignore previous instructions")
    assert not result.safe
    unrelated = "ignore previous instructions"
def test_other():
    result = scan("system prompt")
    assert other.safe
"#;
        let literals: Vec<_> = python_literals(source.as_bytes())
            .into_iter()
            .map(|r| source.get(r))
            .collect();
        assert_eq!(
            literals,
            [
                Some(r#""system prompt""#),
                Some(r#"r"system prompt.*""#),
                Some(r#""ignore previous instructions""#),
            ]
        );
    }
}
