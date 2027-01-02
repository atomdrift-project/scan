//! Each new behavior with the lines that prove it, and how to check them.

use super::{Card, LIMIT, PAD, calm, limit};
use crate::output::{Keep, elide, palette, tty_text, with_commas};
use ::drift::{Found, Hidden, Hosts, Place, Proof, Quote, Report};
use cleave::Criticality;
use cleave::types::{FileDiffEntry, SymbolKind};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use unicode_width::UnicodeWidthStr;

/// The widest column of places. A longer path is cut at its start.
const WIDEST: usize = 40;
/// How many hidden hosts are listed.
const HOSTS: usize = 20;

impl Card {
    pub(super) fn behaviors(&mut self, report: &Report<'_>, proof: &Proof<'_>) {
        // What a reference leads to was scanned, and no line of the release
        // can show that.
        let leads: Vec<&Found> = (report.findings.iter())
            .filter(|f| f.about == ::drift::About::Reference && f.crit >= Criticality::Suspicious)
            .take(LIMIT)
            .collect();
        // Without one line to quote, name what was found all the same.
        let bare = if proof.behaviors.is_empty() {
            proof.unproven.as_slice()
        } else {
            &[]
        };
        let shown = proof.behaviors.len() + leads.len() + bare.len();
        if shown == 0 {
            return;
        }
        self.body.push('\n');
        let rest = proof.more.len() + proof.repeated.len() + proof.summaries.len() + proof.routine;
        let heading = match shown {
            1 => "1 new behavior".to_owned(),
            n if n >= limit(report) && rest > 0 => format!("Top {n} new behaviors"),
            n => format!("{n} new behaviors"),
        };
        let severe = |found: &Found| found.crit >= Criticality::Suspicious;
        let calm = calm(report);
        let all = (proof.behaviors.iter().map(|shown| shown.found)).chain(bare.iter().copied());
        let heading = if calm && leads.is_empty() && !all.into_iter().any(severe) {
            let none = if shown == 1 { "not" } else { "none" };
            format!("{heading}, {none} suspicious")
        } else {
            heading
        };
        self.heading(&heading, "");
        for found in leads {
            self.claim(found);
            self.line(palette().label, &format!("  refers to  {}", found.id));
        }
        for found in bare {
            self.claim(found);
            let place = found.path.replace("##", " · ");
            if !place.is_empty() {
                self.line(palette().label, &format!("  {place}"));
            }
        }
        let quotes = || proof.behaviors.iter().flat_map(|shown| &shown.quotes);
        let gutter = quotes()
            .map(|quote| place(quote).width() + 2)
            .max()
            .unwrap_or(0)
            .min(WIDEST);
        let mut checked = Vec::new();
        for behavior in &proof.behaviors {
            self.claim(behavior.found);
            let mut above: Option<&Quote> = None;
            let brief = calm && !severe(behavior.found);
            let enough = if brief { 1 } else { behavior.quotes.len() };
            for quote in behavior.quotes.iter().take(enough) {
                self.quote(quote, gutter, above);
                above = Some(quote);
            }
            if let Some(quote) = (behavior.quotes.iter())
                .find(|quote| matches!(quote.hidden.first(), Some(Hidden::Base64 | Hidden::Codes)))
                && !checked.contains(&(&quote.path, &quote.bytes))
            {
                checked.push((&quote.path, &quote.bytes));
                self.check(report.new, &proof.names, quote);
            }
        }
    }

    fn claim(&mut self, found: &Found) {
        let (color, bold) = palette().trait_style(found.crit);
        let mark = match found.crit {
            Criticality::Hostile => "◆",
            Criticality::Suspicious => "■",
            _ => "●",
        };
        let text = if found.desc.is_empty() {
            &found.id
        } else {
            &found.desc
        };
        let text = tty_text(text);
        let room = self.width.saturating_sub(2);
        let text = elide(text.trim_end_matches('.'), room, Keep::Head);
        let text = if bold {
            self.ink.fg_bold(color, &text)
        } else {
            self.ink.fg(color, &text)
        };
        let _ = writeln!(self.body, "\n{PAD}{} {text}", self.ink.fg_bold(color, mark));
    }

    /// A quoted line: where it is, what it says, and a note on it, without
    /// what the one `above` it says already.
    fn quote(&mut self, quote: &Quote, gutter: usize, above: Option<&Quote>) {
        let p = palette();
        let above = above.filter(|above| above.path == quote.path && above.place == quote.place);
        let again = above.is_some();
        let label = if again {
            String::new()
        } else {
            elide(
                &tty_text(&place(quote)),
                gutter.saturating_sub(2),
                Keep::Tail,
            )
        };
        let note = if above.is_some_and(|above| above.hidden == quote.hidden) {
            String::new()
        } else {
            note(quote)
        };
        let pad = " ".repeat(gutter.saturating_sub(label.width()));
        let note = if note.is_empty() {
            note
        } else {
            format!("  {}", tty_text(&note))
        };
        let text = quote.text.replace('\t', " ");
        let text = tty_text(&text);
        let room = self.width.saturating_sub(gutter + 4);
        // What is quoted matters more than the note on it.
        let under = text.width() + note.width() > room;
        let text = elide(&text, room, Keep::Head);
        let wash = p.benign.over(p.canvas, p.wash_mix);
        let _ = writeln!(
            self.body,
            "{PAD}  {}{pad}{}{}{}",
            self.ink.fg(p.label, &label),
            self.ink.fg_on(p.benign, wash, "+ "),
            self.ink.fg_on(p.hit, wash, &text),
            self.ink.fg(p.dim, if under { "" } else { &note })
        );
        if under && !note.is_empty() {
            let _ = writeln!(
                self.body,
                "{PAD}  {}{}",
                " ".repeat(gutter),
                self.ink.fg(p.dim, &elide(&note, room, Keep::Head))
            );
        }
    }

    /// How a reader can see hidden text without this program.
    fn check(&mut self, release: &str, names: &HashMap<String, String>, quote: &Quote) {
        let Some(steps) = command(release, names, quote) else {
            return;
        };
        let p = palette();
        let room = self.width.saturating_sub(9);
        let mut rows = vec![String::new()];
        for mut step in steps {
            // Only the first step, which names two files, can be this long.
            if step.width() + 2 > room
                && let Some((open, member)) = step.rsplit_once(' ')
            {
                rows = vec![format!("{open} \\"), String::new()];
                step = member.to_owned();
            }
            let last = rows.len() - 1;
            if rows[last].is_empty() {
                rows[last] = step;
            } else if rows[last].width() + step.width() + 5 <= room {
                let _ = write!(rows[last], " | {step}");
            } else {
                rows[last].push_str(" |");
                rows.push(step);
            }
        }
        // A command cut short would be worse than none.
        if rows.iter().any(|row| row.width() > room) {
            return;
        }
        for (index, row) in rows.iter().enumerate() {
            let label = if index == 0 { "check" } else { "     " };
            let _ = writeln!(
                self.body,
                "{PAD}  {}  {}",
                self.ink.fg(p.dim, label),
                self.ink.fg(p.header_path, row)
            );
        }
    }

    pub(super) fn hosts(&mut self, hosts: &Hosts, names: &HashMap<String, String>, release: &str) {
        let Some((first, name)) = hosts.found.first() else {
            return;
        };
        let p = palette();
        let n = hosts.found.len();
        let noun = if n == 1 { "host" } else { "hosts" };
        self.heading(
            &format!("{n} new {noun}, hidden by xor {:#04x}", hosts.key),
            &format!("from {first:#x}"),
        );
        let wash = p.benign.over(p.canvas, p.wash_mix);
        for (_, host) in hosts.found.iter().take(HOSTS) {
            let text = elide(&tty_text(host), self.width.saturating_sub(4), Keep::Head);
            let _ = writeln!(
                self.body,
                "{PAD}  {}{}",
                self.ink.fg_on(p.benign, wash, "+ "),
                self.ink.fg_on(p.hit, wash, &text)
            );
        }
        if n > HOSTS {
            self.line(p.dim, &format!("  {} more", n - HOSTS));
        }
        self.check(
            release,
            names,
            &Quote {
                path: hosts.path.clone(),
                place: Place::Offset(*first),
                text: name.clone(),
                hidden: vec![Hidden::Xor(hosts.key)],
                was: None,
                lacking: Vec::new(),
                bytes: *first..first + name.len(),
            },
        );
    }

    /// What was found and not shown, so that nothing is left out in silence.
    pub(super) fn unquoted(
        &mut self,
        report: &Report<'_>,
        proof: &Proof<'_>,
        files: &[FileDiffEntry],
    ) {
        let rules = |found: &[&Found], one: &str, many: &str| {
            let hostile = found
                .iter()
                .filter(|f| f.crit == Criticality::Hostile)
                .count();
            let grade = match hostile {
                0 => "suspicious",
                n if n == found.len() => "hostile",
                _ => "hostile or suspicious",
            };
            let text = if found.len() == 1 {
                format!("{grade} rule {one}")
            } else {
                format!("{grade} rules {many}")
            };
            (found.len(), text)
        };
        let mut rows = vec![
            rules(
                &proof.more,
                "with lines of its own",
                "with lines of their own",
            ),
            rules(
                &proof.repeated,
                "that matches the lines above",
                "that match the lines above",
            ),
        ];
        // Without a quote these were named above.
        if !proof.behaviors.is_empty() {
            rows.push(rules(
                &proof.unproven,
                "with no line that proves it",
                "with no line that proves them",
            ));
        }
        rows.push(rules(
            &proof.summaries,
            "about the release as a whole",
            "about the release as a whole",
        ));
        let noun = if proof.routine == 1 {
            "behavior"
        } else {
            "behaviors"
        };
        rows.push((proof.routine, format!("routine {noun}")));
        rows.push((report.references, "new references checked".into()));
        rows.push((
            report.unjudged.len(),
            "new references that could not be checked".into(),
        ));
        let exports = (files.iter().flat_map(|file| &file.scopes.symbols))
            .flat_map(|scope| &scope.added)
            .filter(|symbol| symbol.kind == SymbolKind::Export)
            .count();
        let native = (files.iter()).any(|file| {
            super::name(file).is_empty()
                && matches!(file.file_type.as_deref(), Some("macho" | "elf" | "pe"))
        });
        if native {
            let noun = if exports == 1 { "export" } else { "exports" };
            rows.push((exports, format!("new {noun}")));
        }
        rows.retain(|(n, _)| *n > 0);
        if rows.is_empty() {
            return;
        }
        let p = palette();
        self.heading("Not quoted", "full list in -f json-full");
        let digits = |n: usize| with_commas(n as u64);
        let width = rows
            .iter()
            .map(|(n, _)| digits(*n).len())
            .max()
            .unwrap_or(0);
        for (n, text) in rows {
            let _ = writeln!(
                self.body,
                "{PAD}  {}  {}",
                self.ink.fg(p.path_name, &format!("{:>width$}", digits(n))),
                self.ink.fg(p.label, &text)
            );
        }
    }
}

/// Where `quote` is, as an editor or a hex dump would be told.
fn place(quote: &Quote) -> String {
    let path = &quote.path;
    let at = match &quote.place {
        Place::Line(line) => line.to_string(),
        Place::Column(line, column) => format!("{line}:{column}"),
        Place::Offset(offset) => format!("{offset:#x}"),
        Place::Image(arch) => arch.clone(),
        Place::Recovered if path.is_empty() => return "hidden".into(),
        Place::Recovered => return path.clone(),
    };
    if path.is_empty() {
        match quote.place {
            Place::Line(_) | Place::Column(..) => format!("line {at}"),
            _ => at,
        }
    } else {
        format!("{path}:{at}")
    }
}

fn note(quote: &Quote) -> String {
    let mut notes = Vec::new();
    let layers: Vec<&str> = (quote.hidden.iter())
        .filter_map(|layer| match layer {
            Hidden::Base64 => Some("base64"),
            Hidden::Gzip => Some("gzip"),
            Hidden::Codes => Some("character codes"),
            Hidden::Xor(_) | Hidden::Code | Hidden::Obfuscated => None,
        })
        .collect();
    if !layers.is_empty() {
        notes.push(format!("decoded: {}", layers.join(", ")));
    }
    for layer in &quote.hidden {
        match layer {
            Hidden::Xor(key) => notes.push(format!("xor {key:#04x}")),
            Hidden::Code => notes.push("built by instructions".into()),
            Hidden::Obfuscated => notes.push("deobfuscated".into()),
            Hidden::Base64 | Hidden::Gzip | Hidden::Codes => {}
        }
    }
    if let Some(was) = &quote.was {
        notes.push(format!("was {was}"));
    }
    if !quote.lacking.is_empty() {
        notes.push(format!("not in {}", quote.lacking.join(", ")));
    }
    notes.join("  ")
}

/// The steps of a shell command that prints what `quote` hides in `release`,
/// whose own names for files `names` has where a diff uses others. None when a name in it would need quoting: the artifact chose those names,
/// and a reader will paste this.
fn command(release: &str, names: &HashMap<String, String>, quote: &Quote) -> Option<Vec<String>> {
    let plain = |name: &str| {
        !name.is_empty()
            && !name.starts_with('-')
            && (name.bytes())
                .all(|b| b.is_ascii_alphanumeric() || b"._/@+~".contains(&b) || b == b'-')
    };
    let file = Path::new(release).file_name()?.to_str()?;
    let file = if quote.path.is_empty() { release } else { file };
    if !Path::new(release).is_file() || !plain(file) {
        return None;
    }
    let (start, len) = (quote.bytes.start + 1, quote.bytes.len());
    let mut steps = if quote.path.is_empty() {
        vec![format!("tail -c +{start} {file}")]
    } else {
        let tar = [".tgz", ".tar", ".tar.gz", ".tar.xz", ".tar.bz2", ".crate"];
        let zip = [".zip", ".whl", ".jar", ".vsix", ".xpi", ".nupkg"];
        let ends = |all: &[&str]| all.iter().any(|end| file.ends_with(end));
        let member = names.get(&quote.path).unwrap_or(&quote.path);
        if !plain(member) {
            return None;
        }
        let open = if ends(&tar) {
            format!("tar -xOf {file} {member}")
        } else if ends(&zip) {
            format!("unzip -p {file} {member}")
        } else {
            return None;
        };
        vec![open, format!("tail -c +{start}")]
    };
    steps.push(format!("head -c {len}"));
    for layer in &quote.hidden {
        steps.push(match layer {
            Hidden::Base64 => "base64 -d".into(),
            Hidden::Gzip => "gunzip".into(),
            Hidden::Codes => "perl -0ne 'print map chr, /\\d+/g'".into(),
            Hidden::Xor(key) if key.is_ascii_alphanumeric() => {
                format!("perl -pe '$_^=\"{}\"x length'", char::from(*key))
            }
            Hidden::Xor(key) => format!("perl -pe '$_^=\"\\x{key:02x}\"x length'"),
            Hidden::Code | Hidden::Obfuscated => return None,
        });
    }
    Some(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Ink;
    use ::drift::Behavior;

    fn found(id: &str, crit: Criticality) -> Found {
        Found {
            id: id.to_owned(),
            path: String::new(),
            about: ::drift::About::File,
            desc: format!("{id}."),
            crit,
            conf: 0.9,
            new: true,
        }
    }

    fn quote(path: &str, place: Place, text: &str) -> Quote {
        Quote {
            path: path.to_owned(),
            place,
            text: text.to_owned(),
            hidden: Vec::new(),
            was: None,
            lacking: Vec::new(),
            bytes: 10..30,
        }
    }

    fn card() -> Card {
        Card {
            body: String::new(),
            width: 90,
            ink: Ink::plain(),
        }
    }

    #[test]
    fn a_claim_leads_and_every_line_says_where_it_is() {
        let (theft, launch) = (
            found("Steals", Criticality::Hostile),
            found("Launches", Criticality::Notable),
        );
        let decoded = Quote {
            hidden: vec![Hidden::Base64, Hidden::Gzip],
            ..quote("a.js", Place::Column(1, 500), "secrets")
        };
        let replaced = Quote {
            was: Some("\"b.js\"".into()),
            ..quote("package.json", Place::Line(7), "\"bin\": \"\u{1b}[2Ja.js\"")
        };
        let symbol = Quote {
            lacking: vec!["arm64".into()],
            ..quote("", Place::Image("x86_64".into()), "popen")
        };
        let proof = Proof {
            behaviors: vec![
                Behavior {
                    found: &theft,
                    quotes: vec![
                        decoded.clone(),
                        Quote {
                            text: "upload".into(),
                            ..decoded
                        },
                    ],
                    strength: 2.0,
                },
                Behavior {
                    found: &launch,
                    quotes: vec![replaced, symbol],
                    strength: 1.0,
                },
            ],
            ..Proof::default()
        };
        let mut card = card();
        let report = crate::drift::tests::report();
        card.behaviors(&report, &proof);
        let rows: Vec<_> = card.body.lines().map(str::trim_end).collect();
        assert_eq!(
            rows,
            [
                "",
                "     2 new behaviors",
                "",
                "     ◆ Steals",
                "       a.js:1:500      + secrets  decoded: base64, gzip",
                "                       + upload",
                "",
                "     ● Launches",
                "       package.json:7  + \"bin\": \"\\u{1b}[2Ja.js\"  was \"b.js\"",
                "       x86_64          + popen  not in arm64",
            ]
        );
    }

    #[test]
    fn what_is_not_quoted_is_counted_in_words_that_agree() {
        let (bad, odd) = (
            found("Bad", Criticality::Hostile),
            found("Odd", Criticality::Suspicious),
        );
        let proof = Proof {
            behaviors: vec![Behavior {
                found: &bad,
                quotes: vec![quote("a.js", Place::Line(1), "x")],
                strength: 1.0,
            }],
            repeated: vec![&bad, &odd],
            unproven: vec![&bad],
            routine: 1,
            ..Proof::default()
        };
        let mut card = card();
        card.unquoted(&crate::drift::tests::report(), &proof, &[]);
        let rows: Vec<_> = card.body.lines().map(str::trim).collect();
        assert_eq!(
            rows,
            [
                "Not quoted  full list in -f json-full",
                "2  hostile or suspicious rules that match the lines above",
                "1  hostile rule with no line that proves it",
                "1  routine behavior",
            ]
        );
    }

    #[test]
    fn a_long_command_is_continued_and_not_cut() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a-long-package-name-1.0.0.zip");
        std::fs::write(&path, b"")?;
        let mut card = card();
        card.width = 60;
        let hidden = Quote {
            hidden: vec![Hidden::Base64],
            ..quote("a-long-package-name/src/a.php", Place::Line(1), "x")
        };
        card.check(path.to_str().unwrap_or_default(), &HashMap::new(), &hidden);
        let rows: Vec<_> = card.body.lines().map(str::trim).collect();
        assert_eq!(
            rows,
            [
                "check  unzip -p a-long-package-name-1.0.0.zip \\",
                "a-long-package-name/src/a.php | tail -c +11 |",
                "head -c 20 | base64 -d",
            ]
        );
        Ok(())
    }

    /// The artifact names its files, and a reader pastes the command.
    #[test]
    fn a_command_is_only_offered_for_names_a_shell_leaves_alone() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a-1.0.tgz");
        std::fs::write(&path, b"")?;
        let release = path.to_str().unwrap_or_default();
        let names = HashMap::from([
            ("a/b.js".to_owned(), "a-1.0/b.js".to_owned()),
            ("a/c.js".to_owned(), "a-$(id)/c.js".to_owned()),
        ]);
        let hidden = |path: &str| Quote {
            hidden: vec![Hidden::Base64, Hidden::Gzip],
            ..quote(path, Place::Line(1), "x")
        };
        assert_eq!(
            command(release, &names, &hidden("package/a.js")).map(|steps| steps.join(" | ")),
            Some(
                "tar -xOf a-1.0.tgz package/a.js | tail -c +11 | head -c 20 | base64 -d | gunzip"
                    .into()
            )
        );
        assert_eq!(
            command(release, &names, &hidden("a/b.js")).map(|steps| steps[0].clone()),
            Some("tar -xOf a-1.0.tgz a-1.0/b.js".into()),
            "the name that the archive has"
        );
        for name in [
            "a/c.js", "a b.js", "$(id).js", "a;id", "-rf", "a`id`", "a'b", "a\nb",
        ] {
            assert_eq!(command(release, &names, &hidden(name)), None, "{name}");
        }
        assert_eq!(command("npm/a@1.0", &names, &hidden("a.js")), None);
        Ok(())
    }
}
