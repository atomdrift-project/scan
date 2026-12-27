//! The terminal's account of a comparison.

use std::path::Path;

use ::drift::{Answer, Files, Found, Report, Score, Traits, Verdict};
use cleave::Criticality;

use super::classification;
use crate::Classification;
use crate::output::{Ink, class_color, palette, tty_text};

/// Findings shown before the rest are counted.
const SHOWN: usize = 12;

/// The terminal's account: the verdict, what earned it, and what else
/// there is to know.
pub(super) fn render(report: &Report<'_>, ink: Ink) -> String {
    let p = palette();
    let existing = classification(report.existing_verdict);
    let class = classification(report.verdict);
    // A quiet change to something still bad is not called benign.
    let (color, word) = match (class, existing) {
        (Classification::Benign, Classification::Hostile | Classification::Suspicious) => (
            class_color(existing),
            format!("STILL {}", existing.as_str().to_uppercase()),
        ),
        _ => (class_color(class), class.as_str().to_uppercase()),
    };
    let headline = match class {
        Classification::Benign if report.worst_finding() > Verdict::Benign => {
            "what this release added is too little to call suspicious"
        }
        Classification::Benign => "nothing suspicious was added",
        Classification::Suspicious if report.findings.is_empty() && report.llm.is_some() => {
            "this release needs a look"
        }
        Classification::Suspicious => "this release added suspicious behavior",
        Classification::Hostile => "this release added hostile behavior",
    };
    let (old, new) = short_names(report.old, report.new);
    let mut out = format!(
        "\n  {}  {}\n  {} {} {}\n",
        ink.fg_bold(color, &word),
        ink.fg(p.path_name, headline),
        ink.fg(p.header_path, &tty_text(old)),
        ink.fg(p.very_dim, "\u{2192}"),
        ink.fg(p.header_path, &tty_text(new)),
    );
    let test = match report.traits {
        Traits::Kept => None,
        Traits::Downgraded => Some("suspicious and hostile findings count as notable"),
        Traits::Dropped => Some("every finding is left out"),
    };
    if let Some(test) = test {
        let note = format!("TEST: {test}");
        out.push_str(&format!("  {}\n", ink.fg(p.note, &note)));
    }
    let severe = |finding: &&Found| finding.crit >= Criticality::Suspicious;
    let shown: Vec<&Found> = report.findings.iter().filter(severe).take(SHOWN).collect();
    for finding in &shown {
        let class = if finding.crit == Criticality::Hostile {
            Classification::Hostile
        } else {
            Classification::Suspicious
        };
        out.push_str(&format!(
            "\n  {}  {}\n     {}",
            ink.fg(class_color(class), "\u{25cf}"),
            ink.fg(p.path_name, &tty_text(&finding.desc)),
            ink.fg(p.dim, &tty_text(&finding.id)),
        ));
        if !finding.path.is_empty() {
            out.push_str(&format!(
                "\n     {}",
                ink.fg(p.label, &tty_text(&finding.path))
            ));
        }
    }
    let more = report.findings.iter().filter(severe).count() - shown.len();
    if more > 0 {
        out.push_str(&format!(
            "\n  {}",
            ink.fg(p.note, &format!("and {more} more"))
        ));
    }
    if !shown.is_empty() {
        out.push('\n');
    }
    let Files {
        added,
        removed,
        changed,
        unchanged,
    } = report.files;
    let counts =
        format!("{changed} changed, {added} added, {removed} removed, {unchanged} unchanged");
    out.push_str(&format!("\n  {}\n", ink.fg(p.dim, &counts)));
    let shown = |grade: Score| {
        format!(
            "{} {:.0}%",
            grade.verdict.as_str(),
            grade.probability * 100.0
        )
    };
    out.push_str(&format!(
        "  {}\n",
        ink.fg(
            p.dim,
            &format!(
                "scanned alone: {} \u{2192} {}{}",
                shown(report.old_grade),
                shown(report.new_grade),
                report.changes_grade.map_or_else(String::new, |grade| {
                    format!("; the changes alone: {}", shown(grade))
                })
            )
        )
    ));
    if let Some(answer) = &report.llm {
        out.push_str(&opinion(answer, ink));
    }
    if existing > Classification::Benign {
        let why = report.existing.first().map_or_else(String::new, |kept| {
            let more = match report.existing.len() {
                1 => String::new(),
                n => format!(", and {} more", n - 1),
            };
            format!(": {}{more}", tty_text(&kept.desc))
        });
        out.push_str(&format!(
            "  {}{}\n",
            ink.fg(
                class_color(existing),
                &format!("! {} before this release too", existing.as_str())
            ),
            ink.fg(p.label, &why),
        ));
    }
    out
}

/// What the model made of the release.
fn opinion(answer: &Answer, ink: Ink) -> String {
    let p = palette();
    let opinion = match answer {
        Answer::Error(error) => {
            return format!(
                "\n  {}\n",
                ink.fg(p.note, &format!("LLM gave no opinion: {}", tty_text(error)))
            );
        }
        Answer::Opinion(opinion) => opinion,
    };
    let color = if answer.alarmed() {
        class_color(Classification::Suspicious)
    } else {
        p.dim
    };
    let mut out = format!(
        "\n  {} {}\n",
        ink.fg(
            color,
            &format!(
                "LLM: malware risk {}/10, silent security fix {}/10.",
                opinion.malware_risk, opinion.silent_patch
            )
        ),
        ink.fg(p.path_name, &tty_text(&opinion.summary)),
    );
    if opinion.changes.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            ink.fg(p.dim, "The changelog accounts for what it was shown.")
        ));
    } else {
        out.push_str(&format!("  {}\n", ink.fg(p.dim, "Not in the changelog:")));
    }
    for change in &opinion.changes {
        out.push_str(&format!(
            "   {} {}  {}\n",
            ink.fg(p.dim, &format!("{:>2}/10", change.malware_risk)),
            ink.fg(p.path_name, &tty_text(&change.description)),
            ink.fg(p.label, &tty_text(&change.path)),
        ));
    }
    out
}

/// Both sides by file name alone, where that tells two local paths apart.
fn short_names<'a>(old: &'a str, new: &'a str) -> (&'a str, &'a str) {
    let name = |side: &'a str| {
        let path = Path::new(side);
        path.exists().then(|| path.file_name()?.to_str()).flatten()
    };
    match (name(old), name(new)) {
        (Some(a), Some(b)) if a != b => (a, b),
        _ => (old, new),
    }
}
