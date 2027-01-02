//! The lines that prove what a comparison found.
//!
//! A rule records where it matched, but one that matched a decoded copy of a
//! file can record an offset into the copy. So a line is quoted only when the
//! newer file holds the matched text there and the older release holds the
//! line nowhere. A reader can then check every one of them.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::ops::Range;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use cleave::types::{Evidence, FileDiffEntry, FileStatus};
use cleave::{Criticality, Finding};

use crate::grade::slices;
use crate::patch::{Content, DECODED, Reader, readers_for, unmask};
use crate::{About, Change, Found, MEMBER, Report, behavior, diff_path};

/// How many lines show one behavior.
const QUOTES: usize = 3;
/// How close together lines of one file must be to tell one story.
const NEAR: usize = 32 * 1024;
/// How far from its recorded offset a value may start: a parsed value is
/// recorded where its key is, a reconstructed one where it is used.
const SLACK: usize = 64;
/// The most of the older release held to check that a line is not in it.
const MAX_OLDER: usize = 128 * 1024 * 1024;
/// The longest line quoted whole. A longer one is quoted around the match.
const WHOLE: usize = 200;
/// How telling a match must be to be quoted. See [`Search::telling`].
const TELLING: f64 = 2.0;
/// The shortest run of base64 that is taken for a blob.
const BLOB: usize = 24;
/// The most places looked at for a match whose own is not recorded.
const MAX_PLACES: usize = 64;
/// How telling decoded text is: what someone hid, they meant.
const DECODED_TELLING: f64 = 16.0;
/// The length past which a word says no more for being longer.
const LONG_WORD: usize = 12;
/// The largest text decoded from one blob.
const MAX_DECODED: u64 = 4 * 1024 * 1024;

/// What the rules matched in the newer side, by file and rule. Kept from its
/// grading, as a comparison itself records only where they matched.
#[derive(Debug, Default)]
pub struct Matches {
    pub(crate) rules: BTreeMap<String, BTreeMap<String, Finding>>,
    /// The architecture of each image in a universal binary, and its bytes.
    images: Vec<(String, Range<usize>)>,
}

impl Matches {
    /// The `wanted` rules of the file called `name`, and the rules they are
    /// made of.
    pub(crate) fn of(report: &cleave::AnalysisReport, name: &str, wanted: &BTreeSet<&str>) -> Self {
        let mut matches = Self::default();
        let members = report.files.iter().map(|member| {
            let inside = member
                .path
                .strip_prefix(&report.target.path)
                .unwrap_or(&member.path)
                .trim_start_matches('!');
            let path = if name.is_empty() || inside.starts_with(DECODED) {
                format!("{name}{inside}")
            } else {
                format!("{name}{MEMBER}{inside}")
            };
            (path, &member.findings)
        });
        for (path, findings) in members.chain([(name.to_owned(), &report.findings)]) {
            let all: HashMap<&str, &Finding> =
                findings.iter().map(|f| (f.id.as_str(), f)).collect();
            let mut next: Vec<&str> = (all.keys().copied())
                .filter(|id| wanted.contains(id))
                .collect();
            let kept = matches.rules.entry(path).or_default();
            while let Some(id) = next.pop() {
                let Some(finding) = all.get(id) else { continue };
                if kept.contains_key(id) {
                    continue;
                }
                kept.insert(id.to_owned(), (*finding).clone());
                next.extend(finding.trait_refs.iter().map(cleave::types::Istr::as_str));
            }
        }
        if name.is_empty() {
            matches.images = images(report);
        }
        matches
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.rules.extend(other.rules);
        self.images.extend(other.images);
    }
}

fn images(report: &cleave::AnalysisReport) -> Vec<(String, Range<usize>)> {
    slices(report)
        .iter()
        .filter_map(|slice| {
            let number = |key| usize::try_from(slice.get(key)?.as_u64()?).ok();
            let start = number("file_offset")?;
            let end = start.checked_add(number("file_size")?)?;
            Some((slice.get("cpu_type")?.as_str()?.to_owned(), start..end))
        })
        .collect()
}

/// Where a quoted line is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// A line of text, from one.
    Line(usize),
    /// A line too long to quote whole, and the column quoted from, from one.
    Column(usize, usize),
    /// A byte offset in a binary.
    Offset(usize),
    /// A symbol one image of a universal binary uses.
    Image(String),
    /// Only in a copy that was recovered from the file.
    Recovered,
}

/// A piece of the newer release that the older one does not have.
#[derive(Debug, Clone, PartialEq)]
pub struct Quote {
    /// The file, as a finding names it. Empty for the artifact itself.
    pub path: String,
    /// Where in that file.
    pub place: Place,
    /// Untrusted text of the artifact.
    pub text: String,
    /// What hid the text, the outermost first.
    pub hidden: Vec<Hidden>,
    /// What the line said before, where one line replaced another.
    pub was: Option<String>,
    /// The images of a universal binary that lack it.
    pub lacking: Vec<String>,
    /// The bytes of the file that hold it, hidden as it is.
    pub bytes: Range<usize>,
}

/// A way to keep text from being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hidden {
    /// Encoded as base64.
    Base64,
    /// Compressed.
    Gzip,
    /// Every byte masked with the same one.
    Xor(u8),
    /// Spelled as a list of character codes, in decimal.
    Codes,
    /// Put together by instructions, so that no string holds it.
    Code,
    /// Readable only once the code around it is undone.
    Obfuscated,
}

/// Something the release newly does, and the lines that show it.
#[derive(Debug)]
pub struct Behavior<'a> {
    /// The finding that tells it best.
    pub found: &'a Found,
    /// At least one.
    pub quotes: Vec<Quote>,
    /// How telling the quotes are together.
    pub strength: f64,
}

/// Names of hosts that the release hides.
#[derive(Debug)]
pub struct Hosts {
    /// The file that holds them.
    pub path: String,
    /// The byte that masks them.
    pub key: u8,
    /// Each with its offset, in order.
    pub found: Vec<(usize, String)>,
}

/// What can be shown of a release, the worst first.
#[derive(Debug, Default)]
pub struct Proof<'a> {
    /// No more than were asked for.
    pub behaviors: Vec<Behavior<'a>>,
    /// Severe findings with lines of their own that there was no room for.
    pub more: Vec<&'a Found>,
    /// Severe findings that match only lines already quoted.
    pub repeated: Vec<&'a Found>,
    /// Severe findings with no line that proves them.
    pub unproven: Vec<&'a Found>,
    /// Severe findings about the release as a whole. They sum up what its files
    /// do, so they only fill room that those leave.
    pub summaries: Vec<&'a Found>,
    /// New behaviors of no great concern that are not among `behaviors`.
    pub routine: usize,
    /// Whether every quote was looked for in all of the older release. If
    /// not, only in the older version of its own file.
    pub whole: bool,
    /// The hosts hidden in a native file.
    pub hosts: Option<Hosts>,
    /// What the archive calls a quoted file, where a diff calls it something
    /// else, as where the directory that holds them all names the version.
    pub names: HashMap<String, String>,
}

impl Change<'_> {
    /// The lines that prove what `report`, which is on this change, found, for
    /// up to `limit` behaviors.
    ///
    /// # Errors
    /// When a side can no longer be read.
    pub fn proof<'a>(&self, report: &'a Report<'_>, limit: usize) -> Result<Proof<'a>> {
        let Some(diff) = &self.compared().diff else {
            return Ok(Proof::default());
        };
        let (older, newer) = readers_for(self.old.path, self.new.path, diff)?;
        let (before, whole) = release(&older)?;
        let aliases = newer.aliases();
        let rules = (report.matches.rules.iter())
            .map(|(path, rules)| (aliased(&aliases, path), rules))
            .collect();
        let mut search = Search {
            rules,
            images: &report.matches.images,
            aliases,
            files: &diff.files,
            older: &older,
            newer: &newer,
            before,
            sources: HashMap::new(),
            counts: HashMap::new(),
        };
        let mut proof = Proof {
            whole,
            ..Proof::default()
        };
        let (severe, routine): (Vec<_>, Vec<_>) = (report.findings.iter())
            .filter(|f| f.about != About::Reference && (f.new || f.crit >= Criticality::Suspicious))
            .partition(|f| f.crit >= Criticality::Suspicious);

        // The best shown of equals goes first, and the rest must add to it.
        let mut waiting = Vec::new();
        let mut summaries = Vec::new();
        for found in severe {
            let (all, hook) = search.candidates(found)?;
            let quotes = search.pick(found, &all, &[]);
            if found.about == About::Change && !hook {
                summaries.push((found, all, quotes));
                continue;
            }
            if let Some(first) = quotes.first() {
                let file = first.quote.path.clone();
                waiting.push((found, all, strength(&quotes), file));
            } else {
                tracing::debug!(id = %found.id, "no line proves it");
                proof.unproven.push(found);
            }
        }
        // One that is worse than all of those is what convicts the release.
        let worst = waiting.iter().map(|(found, ..)| found.crit).max();
        let (convicting, summaries): (Vec<_>, Vec<_>) = (summaries.into_iter())
            .partition(|(found, _, quotes)| Some(found.crit) > worst && !quotes.is_empty());
        waiting.extend(convicting.into_iter().map(|(found, all, quotes)| {
            let file = quotes[0].quote.path.clone();
            (found, all, strength(&quotes), file)
        }));
        waiting.sort_by(|a, b| {
            (b.0.crit, b.0.about)
                .cmp(&(a.0.crit, a.0.about))
                .then(b.2.total_cmp(&a.2))
        });
        // A large payload has the most to show, and would leave no room for
        // the one line elsewhere that starts it.
        let mut files = HashSet::new();
        let crowded: Vec<_> = (waiting.iter().enumerate())
            .filter(|(_, (found, _, _, file))| {
                let starts = found.id.starts_with("objectives/execution/trigger/");
                (starts || found.crit == Criticality::Hostile) && files.insert(file.as_str())
            })
            .map(|(at, _)| at)
            .filter(|at| *at >= limit)
            .take(limit / 2)
            .collect();
        let room = limit - crowded.len();
        for (moved, at) in crowded.into_iter().enumerate() {
            let waited = waiting.remove(at);
            waiting.insert(room + moved, waited);
        }
        let mut seen = Vec::new();
        for (found, all, ..) in waiting {
            let quotes = search.pick(found, &all, &seen);
            if quotes.is_empty() {
                proof.repeated.push(found);
            } else if proof.behaviors.len() == limit {
                proof.more.push(found);
            } else {
                proof.show(found, quotes, &mut seen);
            }
        }

        // What an ordinary program also does is worth a line beside what one
        // would not, so the closest to that come first.
        let mut told: HashSet<&str> = (proof.behaviors.iter())
            .map(|shown| behavior(&shown.found.id))
            .collect();
        let mut routine: Vec<_> = routine
            .into_iter()
            .map(|found| (search.distance(found, &proof.behaviors), found))
            .collect();
        let vote = report.heuristic.as_ref();
        routine.sort_by_key(|(distance, found)| {
            let cited = vote.is_some_and(|vote| {
                [&vote.profile, &vote.supporting_profile].contains(&&Some(found.id.clone()))
            });
            (
                Reverse(cited),
                *distance,
                !found.id.starts_with("objectives/"),
            )
        });
        let mut left = HashSet::new();
        for (_, found) in routine {
            let family = behavior(&found.id);
            if told.contains(family) {
                continue;
            }
            if proof.behaviors.len() < limit {
                let (all, _) = search.candidates(found)?;
                let quotes = search.pick(found, &all, &seen);
                if !quotes.is_empty() {
                    told.insert(family);
                    left.remove(family);
                    proof.show(found, quotes, &mut seen);
                    continue;
                }
            }
            left.insert(family);
        }
        proof.routine = left.len();
        for (found, all, _) in summaries {
            let quotes = search.pick(found, &all, &seen);
            if quotes.is_empty() || proof.behaviors.len() == limit {
                proof.summaries.push(found);
            } else {
                proof.show(found, quotes, &mut seen);
            }
        }
        proof
            .behaviors
            .sort_by_key(|shown| Reverse(shown.found.crit));
        proof.hosts = search.hosts(&proof.behaviors)?;
        proof.names = (search.aliases.into_iter())
            .map(|(name, path)| (path, name))
            .filter(|(path, _)| {
                let mut quotes = proof.behaviors.iter().flat_map(|shown| &shown.quotes);
                quotes.any(|quote| quote.path == *path)
                    || proof
                        .hosts
                        .as_ref()
                        .is_some_and(|hosts| hosts.path == *path)
            })
            .collect();
        Ok(proof)
    }
}

impl<'a> Proof<'a> {
    fn show(&mut self, found: &'a Found, quotes: Vec<Candidate>, seen: &mut Vec<Quote>) {
        seen.extend(quotes.iter().map(|c| c.quote.clone()));
        self.behaviors.push(Behavior {
            found,
            strength: strength(&quotes),
            quotes: quotes.into_iter().map(|c| c.quote).collect(),
        });
    }
}

/// A quote that may show a behavior.
#[derive(Debug, Clone)]
struct Candidate {
    quote: Quote,
    telling: f64,
    /// The word that makes it so.
    word: String,
    /// Where it is among the lines decoded from one place.
    order: usize,
}

/// Whether both quotes show the same piece of the release, or part of it.
fn overlap(a: &Quote, b: &Quote) -> bool {
    a.path == b.path
        && if a.place == Place::Recovered || b.place == Place::Recovered {
            a.text.contains(&b.text) || b.text.contains(&a.text)
        } else if [a, b].iter().any(|quote| {
            quote.hidden.contains(&Hidden::Base64) || quote.hidden.contains(&Hidden::Codes)
        }) {
            // What a blob says is not what the line that runs it says.
            a.text == b.text
        } else {
            a.bytes.start < b.bytes.end && b.bytes.start < a.bytes.end
        }
}

fn strength(quotes: &[Candidate]) -> f64 {
    quotes.iter().map(|quote| quote.telling).sum()
}

fn order(c: &Candidate) -> (bool, &str, usize, usize) {
    let manifest = c.quote.path.ends_with("package.json");
    (!manifest, &c.quote.path, c.quote.bytes.start, c.order)
}

/// Every file of a release that can be read, and whether that is all of it.
fn release(side: &Reader<'_>) -> Result<(BTreeMap<String, Vec<u8>>, bool)> {
    let mut files = BTreeMap::new();
    let mut room = MAX_OLDER;
    let mut whole = true;
    for path in side.paths() {
        match side.read(&path)? {
            Content::Bytes(bytes) if bytes.len() <= room => {
                room -= bytes.len();
                files.insert(diff_path(&path).to_owned(), bytes.into_owned());
            }
            Content::Bytes(_) | Content::Archive | Content::Unreadable => whole = false,
        }
    }
    Ok((files, whole))
}

/// A file of the newer release.
struct Source {
    bytes: Vec<u8>,
    binary: bool,
    /// The offset of each line.
    lines: Vec<usize>,
}

impl Source {
    fn new(bytes: Vec<u8>) -> Self {
        let binary = crate::patch::is_binary(&bytes);
        let mut lines = vec![0];
        if !binary {
            lines.extend(memchr::memchr_iter(b'\n', &bytes).map(|end| end + 1));
        }
        Self {
            bytes,
            binary,
            lines,
        }
    }

    /// The line holding `offset`, from zero, and its bytes.
    fn line(&self, offset: usize) -> (usize, Range<usize>) {
        let index = self.lines.partition_point(|start| *start <= offset) - 1;
        let end = (self.lines.get(index + 1)).map_or(self.bytes.len(), |next| next - 1);
        (index, self.lines[index]..end)
    }

    /// Where `value` is, when it is at `offset` or right beside it.
    fn locate(&self, value: &[u8], offset: usize) -> Option<usize> {
        if (self.bytes.get(offset..)?).starts_with(value) {
            return Some(offset);
        }
        let mut from = offset.saturating_sub(SLACK);
        let mut to = offset.saturating_add(SLACK + value.len());
        if !self.binary {
            let (_, line) = self.line(offset);
            (from, to) = (from.max(line.start), to.min(line.end));
        }
        let near = self.bytes.get(from..to.min(self.bytes.len()))?;
        memchr::memmem::find(near, value).map(|at| from + at)
    }

    /// The line around `matched`, or as much of a long one as reads alone.
    fn excerpt(&self, matched: &Range<usize>) -> (Place, Range<usize>) {
        const LEFT: usize = 40;
        const RIGHT: usize = 72;
        const SHORTEST: usize = 16;
        let (index, line) = self.line(matched.start);
        if line.len() <= WHOLE {
            let text = &self.bytes[line.clone()];
            let start = line.start + text.len() - text.trim_ascii_start().len();
            return (
                Place::Line(index + 1),
                start..start + text.trim_ascii().len(),
            );
        }
        let left = matched.start.saturating_sub(LEFT).max(line.start);
        let start = self.bytes[left..matched.start]
            .iter()
            .rposition(|b| b";{},".contains(b))
            .map_or(matched.start, |at| left + at + 1);
        let limit = line.end.min(matched.end.max(start + RIGHT));
        // Stop where the statement or the entry does, or else at the last
        // break before there is no more room.
        let mut depth = 0_i32;
        let mut end = None;
        for (at, byte) in self.bytes[start..limit].iter().enumerate() {
            let at = start + at;
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
            if at < matched.end {
                continue;
            }
            // The bracket that held all of this is not part of it.
            if depth < 0 && matches!(byte, b')' | b']') {
                end = Some(at);
                break;
            }
            if !b";,}{".contains(byte) {
                continue;
            }
            end = Some(at + usize::from(*byte != b','));
            if at - start >= SHORTEST && (depth < 0 || (depth == 0 && *byte != b'}')) {
                break;
            }
        }
        let mut end = end.unwrap_or(limit);
        // Text hidden in invisible characters is as long as it is.
        while end < line.end && self.bytes[end] & 0xc0 == 0x80 {
            end += 1;
        }
        let rest = &self.bytes[end..line.end];
        if rest.first().is_some_and(|b| !b.is_ascii())
            && let Ok(rest) = std::str::from_utf8(rest)
        {
            let hidden = rest.chars().take_while(|c| invisible(*c));
            end += hidden.map(char::len_utf8).sum::<usize>();
        }
        (Place::Column(index + 1, start - line.start + 1), start..end)
    }
}

struct Search<'a> {
    /// What matched in each file, by its path in the diff.
    rules: BTreeMap<String, &'a BTreeMap<String, Finding>>,
    images: &'a [(String, Range<usize>)],
    aliases: HashMap<String, String>,
    files: &'a [FileDiffEntry],
    older: &'a Reader<'a>,
    newer: &'a Reader<'a>,
    /// The older release.
    before: BTreeMap<String, Vec<u8>>,
    /// Files of the newer release read so far.
    sources: HashMap<String, Option<Source>>,
    /// How telling each word is, by file.
    counts: HashMap<(String, String), f64>,
}

impl Search<'_> {
    /// The quotes that show `found` best, in order, or none when they do not
    /// amount to it. Those `seen` already are left out.
    fn pick(&self, found: &Found, all: &[Candidate], seen: &[Quote]) -> Vec<Candidate> {
        // A rule about a package can rest on several files of it, and the
        // lines of any other on one stretch of its own.
        let apart = found.about == About::Change
            || !matches!(self.sources.get(carrier(&found.path)), Some(Some(s)) if !s.binary);
        // A severe claim needs more than one line to rest on, unless one thing
        // is all its rule looks for.
        let single = (all.windows(2)).all(|pair| pair[0].word == pair[1].word);
        let enough = if found.crit >= Criticality::Suspicious && !apart && !single {
            2
        } else {
            1
        };
        let mut best: Vec<Candidate> = Vec::new();
        for (at, first) in all.iter().enumerate() {
            let mut group: Vec<&Candidate> = (all[at..].iter())
                .take_while(|c| {
                    apart
                        || (c.quote.path == first.quote.path
                            && c.quote.bytes.start - first.quote.bytes.start <= NEAR)
                })
                .collect();
            group.sort_by(|a, b| b.telling.total_cmp(&a.telling));
            // The same word again says nothing more, unless it is all there is.
            let mut words: Vec<&str> = Vec::new();
            group.retain(|c| {
                let again = |word: &&str| word.contains(&c.word) || c.word.contains(*word);
                let fresh = single || !words.iter().any(again);
                if fresh {
                    words.push(&c.word);
                }
                fresh
            });
            let mut apiece: Vec<&Candidate> = Vec::new();
            for c in group {
                if !apiece.iter().any(|kept| overlap(&kept.quote, &c.quote)) {
                    apiece.push(c);
                }
            }
            let mut group = apiece;
            if group.len() < enough {
                continue;
            }
            group.retain(|c| !seen.iter().any(|shown| overlap(shown, &c.quote)));
            let mut files: HashMap<&str, usize> = HashMap::new();
            group.retain(|c| {
                let count = files.entry(&c.quote.path).or_default();
                *count += 1;
                *count
                    <= if apart && !c.quote.path.is_empty() {
                        2
                    } else {
                        QUOTES
                    }
            });
            group.truncate(QUOTES);
            if group.iter().map(|c| c.telling).sum::<f64>() > strength(&best) {
                best = group.into_iter().cloned().collect();
            }
            if apart {
                break;
            }
        }
        best.sort_by(|a, b| order(a).cmp(&order(b)));
        best
    }

    /// Each thing `found` matched that can be quoted, in order of place, and
    /// whether it is about an install hook whose target is known.
    fn candidates(&mut self, found: &Found) -> Result<(Vec<Candidate>, bool)> {
        let mut all = Vec::new();
        let mut hooked = false;
        if found.about == About::Change {
            let refs: Vec<String> = self
                .files
                .iter()
                .filter(|file| diff_path(&file.path) == found.path)
                .flat_map(|file| &file.findings)
                .filter(|rule| rule.id.as_str() == found.id)
                .flat_map(|rule| rule.trait_refs.iter().map(ToString::to_string))
                .collect();
            let members: Vec<String> = (self.rules.keys())
                .filter(|path| found.path.is_empty() || **path == found.path)
                .cloned()
                .collect();
            for path in members {
                for id in &refs {
                    self.collect(&path, id, &mut all)?;
                }
            }
            let hook = self.files.iter().find_map(|file| {
                let manifest = diff_path(&file.path);
                Some((manifest, hook_target(manifest, self.files)?))
            });
            if let Some((manifest, target)) = hook
                && refs.iter().any(|id| id.contains("install-hook"))
                && (found.path.is_empty() || found.path == manifest)
            {
                hooked = true;
                self.follow(manifest, target, &mut all)?;
            }
        } else {
            self.collect(&found.path, &found.id, &mut all)?;
        }
        all.sort_by(|a, b| {
            order(a)
                .cmp(&order(b))
                .then(b.telling.total_cmp(&a.telling))
        });
        all.dedup_by(|b, a| a.quote.place == b.quote.place && a.quote.text == b.quote.text);
        Ok((all, hooked))
    }

    /// Follow an install hook: the lines of its `manifest` that name its
    /// `target`, and those of the target that name another new file.
    fn follow(&mut self, manifest: &str, target: &str, all: &mut Vec<Candidate>) -> Result<()> {
        let base = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
        let added = (self.files.iter())
            .filter(|file| file.status == FileStatus::Added && !file.path.contains(DECODED))
            .map(|file| diff_path(&file.path))
            .filter(|path| *path != target)
            .map(base)
            .collect();
        for (path, names) in [(manifest, vec![base(target)]), (target, added)] {
            self.load(path)?;
            for name in names {
                let Some(Some(source)) = self.sources.get(path) else {
                    continue;
                };
                let places: Vec<usize> = memchr::memmem::find_iter(&source.bytes, &name).collect();
                for at in places {
                    if let Some(mut line) = self.quote(path, at..at + name.len(), 0.0) {
                        line.telling = 2.0 * DECODED_TELLING;
                        // Each such line is a step of its own.
                        line.word.clone_from(&line.quote.text);
                        all.push(line);
                    }
                }
            }
        }
        Ok(())
    }

    /// What the rule `id` and the rules it is made of matched in `path`.
    fn collect(&mut self, path: &str, id: &str, all: &mut Vec<Candidate>) -> Result<()> {
        let Some(&rules) = self.rules.get(path) else {
            return Ok(());
        };
        let mut told = HashSet::new();
        let mut next = vec![id];
        while let Some(id) = next.pop() {
            let Some(rule) = rules.get(id).filter(|_| told.insert(id)) else {
                continue;
            };
            for evidence in &rule.evidence {
                // An archive's own finding says which member it matched in.
                let member = (evidence.location.as_deref())
                    .and_then(|location| location.strip_prefix("archive:")?.rsplit_once(':'))
                    .map(|(member, _)| member.trim_end_matches(|c: char| c.is_ascii_digit()))
                    .map(|member| member.trim_end_matches(':'))
                    .map(|member| member.strip_suffix(":offset").unwrap_or(member));
                // One in an archive inside it is joined to that by one mark here.
                let member = member.map(|member| {
                    aliased(
                        &self.aliases,
                        &member.replace(MEMBER, "!").replace('!', MEMBER),
                    )
                });
                let path = match &member {
                    Some(member) if path.is_empty() => member,
                    Some(member)
                        if (member.strip_prefix(path))
                            .is_some_and(|inner| inner.starts_with(MEMBER)) =>
                    {
                        member
                    }
                    _ => path,
                };
                self.load(path)?;
                let before = all.len();
                self.evidence(path, evidence, all);
                tracing::trace!(
                    id,
                    path,
                    method = evidence.method.as_str(),
                    value = %evidence.value.escape_debug(),
                    location = ?evidence.location,
                    offsets = ?evidence.offsets,
                    quoted = all.len() - before,
                    "evidence"
                );
            }
            next.extend(rule.trait_refs.iter().map(cleave::types::Istr::as_str));
        }
        Ok(())
    }

    fn evidence(&mut self, path: &str, evidence: &Evidence, all: &mut Vec<Candidate>) {
        let Some(Some(source)) = self.sources.get(carrier(path)) else {
            return;
        };
        let value = evidence.value.as_bytes();
        if value.is_empty() {
            return;
        }
        let mut found = Vec::new();
        let mut hidden = Vec::new();
        // What is recorded of a script that a file declares counts from where
        // the script starts, which is not recorded.
        let declared =
            (path.strip_prefix(carrier(path))).is_some_and(|inner| inner.starts_with(MEMBER));
        let recorded = if declared {
            let all = memchr::memmem::find_iter(&source.bytes, value).take(MAX_PLACES);
            found.extend(all.map(|at| at..at + value.len()));
            if found.is_empty() {
                let blob = |start| decoded(path, source, start, &evidence.value);
                hidden.extend(blobs(&source.bytes).find_map(blob));
            }
            Vec::new()
        } else {
            offsets(evidence)
        };
        // The path of a layer says where in the file it starts, and what is
        // recorded of it counts from there.
        let layer = (path.split_once(DECODED))
            .and_then(|(_, layer)| layer.split(DECODED).next()?.split_once('@'))
            .and_then(|(kind, at)| Some((kind, trailing_offset(at)?)));
        for &offset in &recorded {
            let assembled = evidence.method == "encoded_string";
            let inner = layer
                .filter(|(kind, _)| kind.starts_with("base64"))
                .and_then(|(_, start)| decoded(path, source, start, &evidence.value));
            let plain =
                layer.and_then(|(_, start)| source.locate(value, start.checked_add(offset)?));
            if inner.is_some() {
                hidden.extend(inner);
            } else if let Some(at) = plain {
                found.push(at..at + value.len());
            } else if let Some(at) = source
                .locate(value, offset)
                .filter(|_| assembled && source.binary)
            {
                hidden.push(Candidate {
                    quote: Quote {
                        path: path.to_owned(),
                        place: Place::Offset(at),
                        text: evidence.value.clone(),
                        hidden: vec![Hidden::Code],
                        was: None,
                        lacking: Vec::new(),
                        bytes: at..at + value.len(),
                    },
                    telling: LONG_WORD as f64 / 2.0,
                    word: evidence.value.clone(),
                    order: 0,
                });
            } else if let Some(at) = source.locate(value, offset) {
                // A parsed value is recorded where its key is, and a version
                // says nothing without the name of what it is of.
                let entry = evidence.method == "value" && !source.binary;
                let from = if entry { offset.min(at) } else { at };
                found.push(from..at + value.len());
            } else if let Some(masked) = (source.binary)
                .then(|| self.masked(path, source, offset))
                .flatten()
            {
                hidden.push(masked);
            } else if layer.is_some() && !matches!(evidence.method.as_str(), "symbol" | "ast_query")
            {
                // Any program calls methods; it is the strings that are telling.
                hidden.extend(self.recovered(path, source, offset, &evidence.value));
            } else if evidence.match_len.is_some()
                && let Some(start) = (evidence.location.as_deref()).and_then(trailing_offset)
            {
                // It can be anywhere in the blob that holds it.
                let before = source.bytes[..start.min(source.bytes.len())].iter();
                let inside = before.rev().take_while(|b| in_base64(b)).count();
                hidden.extend(decoded(path, source, start - inside, &evidence.value));
            }
        }
        // What a recovered copy and the file both say as often, they say in the
        // same places.
        if layer.is_some() && !declared && found.is_empty() && hidden.is_empty() && !source.binary {
            let places = recorded.iter().collect::<BTreeSet<_>>().len();
            let all = memchr::memmem::find_iter(&source.bytes, value).take(places + 1);
            let same: Vec<_> = all.map(|at| at..at + value.len()).collect();
            if same.len() == places {
                found = same;
            }
        }
        if recorded.is_empty() && !declared && !source.binary {
            found.extend(keyed(&source.bytes, evidence));
        }
        if !source.binary {
            hidden.extend(found.iter().filter_map(|at| spelled(path, source, at)));
        }
        for candidate in hidden {
            // What the card says is absent is the text a reader would look for.
            let text = candidate.quote.text.as_bytes();
            let raw = &source.bytes[candidate.quote.bytes.clone()];
            if !was(&self.before, text) && (raw.is_empty() || !was(&self.before, raw)) {
                all.push(candidate);
            }
        }
        // A match of many lines is quoted for the one that says the most, and
        // its first can be one that the older release has.
        let found: Vec<Vec<_>> = (found.into_iter())
            .map(|matched| match source.binary {
                true => vec![matched],
                false => lines(&source.bytes, matched).take(MAX_PLACES).collect(),
            })
            .collect();
        for matched in found {
            // An entry of a manifest is looked for by name, so that it is
            // telling even when all that is new is a number.
            let least = if evidence.method == "value" {
                TELLING
            } else {
                0.0
            };
            let Some(mut candidate) = (matched.into_iter().rev())
                .filter_map(|line| self.quote(carrier(path), line, least))
                .max_by(|a, b| a.telling.total_cmp(&b.telling))
            else {
                continue;
            };
            // A symbol is known by the image that uses it, not its offset.
            let native = matches!(candidate.quote.place, Place::Offset(_));
            if native && evidence.method == "symbol" {
                let quote = &mut candidate.quote;
                let inside = |image: &&(String, Range<usize>)| image.1.contains(&quote.bytes.start);
                if let Some(image) = self.images.iter().find(inside)
                    && let Some(Some(source)) = self.sources.get(carrier(path))
                {
                    quote.place = Place::Image(image.0.clone());
                    quote.lacking = (self.images.iter())
                        .filter(|other| {
                            let bytes = source.bytes.get(other.1.clone()).unwrap_or_default();
                            !holds(bytes, value)
                        })
                        .map(|other| other.0.clone())
                        .collect();
                }
                let name = evidence.value.as_str();
                quote.text = name
                    .strip_prefix("OBJC_CLASS_$_")
                    .unwrap_or(name)
                    .to_owned();
            }
            all.push(candidate);
        }
    }

    /// `matched` as its line says it, when that is telling and new. It is
    /// `least` telling in any case.
    fn quote(&mut self, path: &str, matched: Range<usize>, least: f64) -> Option<Candidate> {
        let source = self.sources.get(path)?.as_ref()?;
        let (place, bytes) = if source.binary {
            (
                Place::Offset(matched.start),
                printable(&source.bytes, &matched),
            )
        } else {
            source.excerpt(&matched)
        };
        let raw = source.bytes.get(bytes.clone())?;
        let text = String::from_utf8_lossy(raw).into_owned();
        let compared = raw.to_vec();
        let whole_line = matches!(place, Place::Line(_));
        let value = String::from_utf8_lossy(source.bytes.get(matched)?).into_owned();
        let (telling, word) = self.telling(path, &value);
        let telling = (telling * if whole_line { 1.5 } else { 1.0 }).max(least);
        if telling < TELLING || was(&self.before, &compared) {
            return None;
        }
        let was = whole_line.then(|| self.replaced(path, &text)).flatten();
        Some(Candidate {
            quote: Quote {
                path: path.to_owned(),
                place,
                text,
                hidden: Vec::new(),
                was,
                lacking: Vec::new(),
                bytes,
            },
            telling,
            word,
            order: 0,
        })
    }

    /// How much the most telling word of `value` says of `path`: a long word
    /// more than a short one, a rare one more than a common one, and one the
    /// older release lacks more than one it has.
    fn telling(&mut self, path: &str, value: &str) -> (f64, String) {
        let mut best = (0.0_f64, "");
        for word in words(value) {
            let key = (path.to_owned(), word.to_owned());
            let telling = if let Some(known) = self.counts.get(&key) {
                *known
            } else {
                let Some(Some(source)) = self.sources.get(path) else {
                    continue;
                };
                let count = memchr::memmem::find_iter(&source.bytes, word)
                    .take(64)
                    .count()
                    .max(1);
                let known = was(&self.before, word.as_bytes());
                #[allow(clippy::cast_precision_loss)]
                let telling = word.len().min(LONG_WORD) as f64
                    / (1.0 + (count as f64).log2())
                    / if known { 3.0 } else { 1.0 };
                self.counts.insert(key, telling);
                telling
            };
            if telling > best.0 {
                best = (telling, word);
            }
        }
        (best.0, best.1.to_owned())
    }

    /// What the one line that `text` replaced said for the same key.
    fn replaced(&self, path: &str, text: &str) -> Option<String> {
        let key = |line: &str| {
            let end = line.find([':', '='])?;
            let key = line.get(..end)?.trim();
            // Markup and prose have those marks in them too.
            let named = |c: char| c.is_alphanumeric() || " \"'$@_-./[]".contains(c);
            (key.chars().all(named) && key.split(' ').count() <= 3).then(|| key.to_owned())
        };
        let wanted = key(text)?;
        let old = std::str::from_utf8(self.before.get(path)?).ok()?;
        let source = self.sources.get(path)?.as_ref()?;
        let mut same = old.lines().filter(|line| {
            key(line).as_deref() == Some(&wanted) && !holds(&source.bytes, line.trim().as_bytes())
        });
        let line = same.next().filter(|_| same.next().is_none())?;
        let value = line.split_once([':', '='])?.1.trim();
        Some(value.trim_end_matches([',', ';']).to_owned())
    }

    /// `value`, when it was matched at `offset` of a copy of the file that the
    /// older release does not yield, and the file itself does not say it.
    fn recovered(
        &self,
        path: &str,
        source: &Source,
        offset: usize,
        value: &str,
    ) -> Option<Candidate> {
        let gained = (self.files.iter())
            .any(|f| f.status == FileStatus::Added && diff_path(&f.path) == path);
        let text = value.trim();
        let mangled = text.contains('\n') || text.contains("_0x");
        // The order in which an obfuscator runs statements, as in "2|0|1".
        let order = text.contains('|') && text.bytes().all(|b| b.is_ascii_digit() || b == b'|');
        // The alphabet of an encoding of its own. In text, something repeats.
        let alphabet = text.len() >= 32 && text.bytes().collect::<HashSet<_>>().len() == text.len();
        // An entry of a table, as in "TTUgga[hc1jfK9+1]". One worth a look names
        // what it takes, in a string or after a dot.
        let entry = text.contains('[')
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"[]+-$_ ".contains(&b));
        let noise = mangled || order || alphabet || entry;
        if !gained || text.len() < 6 || noise || holds(&source.bytes, text.as_bytes()) {
            return None;
        }
        Some(Candidate {
            quote: Quote {
                path: carrier(path).to_owned(),
                place: Place::Recovered,
                text: text.to_owned(),
                hidden: vec![Hidden::Obfuscated],
                was: None,
                lacking: Vec::new(),
                bytes: 0..0,
            },
            // A short word was hidden too, and says less.
            telling: if text.len() < LONG_WORD {
                DECODED_TELLING / 4.0
            } else {
                DECODED_TELLING
            },
            word: text.to_owned(),
            order: offset,
        })
    }

    /// The text at `offset` of a binary, when one byte masks it.
    fn masked(&self, path: &str, source: &Source, offset: usize) -> Option<Candidate> {
        let bytes = source.bytes.get(offset..)?;
        let entry = self.files.iter().find(|f| diff_path(&f.path) == path)?;
        let strings = entry.scopes.strings.iter().flat_map(|scope| &scope.added);
        let bytes = bytes.get(..bytes.len().min(192))?;
        let (text, at, key) = unmask(bytes, strings.map(|row| row.value.as_str()))?;
        let start = offset.checked_sub(at)?;
        Some(Candidate {
            quote: Quote {
                path: path.to_owned(),
                place: Place::Offset(start),
                text: text.to_owned(),
                hidden: vec![Hidden::Xor(key)],
                was: None,
                lacking: Vec::new(),
                bytes: start..(start + text.len()).min(source.bytes.len()),
            },
            telling: DECODED_TELLING,
            word: text.to_owned(),
            order: 0,
        })
    }

    /// The hosts among the new strings of a file that hides text from `shown`
    /// behaviors with a one-byte mask, which are found under the same one.
    fn hosts(&mut self, shown: &[Behavior<'_>]) -> Result<Option<Hosts>> {
        let quotes = shown.iter().flat_map(|behavior| &behavior.quotes);
        let Some((path, key)) = quotes
            .filter_map(|quote| match quote.hidden.as_slice() {
                [Hidden::Xor(key)] => Some((quote.path.clone(), *key)),
                _ => None,
            })
            .next()
        else {
            return Ok(None);
        };
        self.load(&path)?;
        let Some(Some(source)) = self.sources.get(&path) else {
            return Ok(None);
        };
        let strings = (self.files.iter().filter(|f| diff_path(&f.path) == path))
            .flat_map(|file| &file.scopes.strings)
            .flat_map(|scope| &scope.added);
        let mut found: Vec<(usize, String)> = strings
            .filter(|row| names_host(&row.value))
            .filter_map(|row| {
                let masked: Vec<u8> = row.value.bytes().map(|byte| byte ^ key).collect();
                let at = memchr::memmem::find(&source.bytes, &masked)?;
                let old = was(&self.before, &masked);
                (!old).then(|| (at, row.value.clone()))
            })
            .collect();
        found.sort();
        found.dedup_by(|b, a| b.0 < a.0 + a.1.len());
        Ok((!found.is_empty()).then_some(Hosts { path, key, found }))
    }

    /// How far `found` is from what `shown` rests on, in bytes of one file.
    fn distance(&self, found: &Found, shown: &[Behavior<'_>]) -> usize {
        let places: Vec<usize> = shown
            .iter()
            .flat_map(|behavior| &behavior.quotes)
            .filter(|quote| {
                quote.path == found.path
                    && !matches!(quote.place, Place::Image(_) | Place::Recovered)
            })
            .map(|quote| quote.bytes.start)
            .collect();
        let binary = matches!(self.sources.get(&found.path), Some(Some(s)) if s.binary);
        let Some(rule) = (self.rules.get(&found.path))
            .filter(|_| !binary)
            .and_then(|rules| rules.get(&found.id))
        else {
            return usize::MAX;
        };
        rule.evidence
            .iter()
            .flat_map(offsets)
            .flat_map(|at| places.iter().map(move |place| place.abs_diff(at)))
            .min()
            .unwrap_or(usize::MAX)
    }

    fn load(&mut self, path: &str) -> Result<()> {
        let path = carrier(path);
        if self.sources.contains_key(path) {
            return Ok(());
        }
        // Only what the release added or changed can show anything new.
        let entry = self.files.iter().find(|file| {
            diff_path(&file.path) == path
                && matches!(file.status, FileStatus::Added | FileStatus::Changed)
        });
        let bytes = match entry.map(|file| self.newer.read(&file.path)).transpose()? {
            Some(Content::Bytes(bytes)) => Some(bytes.into_owned()),
            _ => None,
        };
        // The older path can differ where a directory names the version.
        if let Some(file) = entry.filter(|file| file.status == FileStatus::Changed)
            && !self.before.contains_key(path)
            && let Content::Bytes(old) = self.older.read(&file.path)?
        {
            self.before.insert(path.to_owned(), old.into_owned());
        }
        self.sources.insert(path.to_owned(), bytes.map(Source::new));
        Ok(())
    }
}

/// `path` as a diff writes it.
fn aliased(aliases: &HashMap<String, String>, path: &str) -> String {
    let end = ([MEMBER, DECODED]
        .iter()
        .filter_map(|mark| path.find(mark))
        .min())
    .unwrap_or(path.len());
    let (file, inside) = path.split_at(end);
    aliases
        .get(file)
        .map_or_else(|| path.to_owned(), |file| format!("{file}{inside}"))
}

/// The file that holds `path`, where that names something decoded out of a
/// file or a script that one declares, as a workflow does for each of its
/// steps. Otherwise, `path` itself.
#[must_use]
pub fn carrier(path: &str) -> &str {
    let file = path.split_once(DECODED).map_or(path, |(file, _)| file);
    // A member of an archive can have an absolute path too.
    (file.match_indices("!!/"))
        .filter_map(|(at, _)| file.get(..at))
        .find(|outer| outer.ends_with(".yml") || outer.ends_with(".yaml"))
        .unwrap_or(file)
}

/// Where each run of base64 in `bytes` that is long enough to hide something
/// starts.
fn blobs(bytes: &[u8]) -> impl Iterator<Item = usize> {
    let mut at = 0;
    bytes
        .split(|b| !in_base64(b))
        .map(move |run| {
            let start = at;
            at += run.len() + 1;
            (start, run.len())
        })
        .filter(|(_, len)| *len >= BLOB)
        .map(|(start, _)| start)
        .take(MAX_PLACES)
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    memchr::memmem::find(bytes, part).is_some()
}

/// Whether `c` takes up no room or shows as nothing, so that text can be
/// hidden in a run of them: variation selectors, tags, joiners and fillers.
#[must_use]
pub const fn invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{2064}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
}

/// Whether any file of the older release holds `part`.
fn was(before: &BTreeMap<String, Vec<u8>>, part: &[u8]) -> bool {
    // Preparing to look for a long text takes longer than looking, so once.
    let part = memchr::memmem::Finder::new(part);
    before.values().any(|old| part.find(old).is_some())
}

/// The run of printable bytes around `matched`, as `strings` would print it.
fn printable(bytes: &[u8], matched: &Range<usize>) -> Range<usize> {
    let shown = |b: &u8| b.is_ascii_graphic() || *b == b' ';
    let left = matched.start.saturating_sub(WHOLE);
    let start = bytes[left..matched.start]
        .iter()
        .rposition(|b| !shown(b))
        .map_or(left, |at| left + at + 1);
    // The length of a string can be stored before it, and be printable.
    let length = matched.start == start + 1 || bytes[start + 1..].starts_with(b"http");
    let start = start + usize::from(length && start < matched.start);
    let right = bytes.len().min(matched.end.saturating_add(WHOLE));
    let end = bytes[matched.end..right]
        .iter()
        .position(|b| !shown(b))
        .map_or(right, |at| matched.end + at);
    start..end
}

/// Where `evidence` says it matched.
fn offsets(evidence: &Evidence) -> Vec<usize> {
    let recorded = (evidence.offsets.iter()).filter_map(|&offset| usize::try_from(offset).ok());
    let mut all: Vec<usize> = recorded.collect();
    if all.is_empty() {
        all.extend(evidence.location.as_deref().and_then(trailing_offset));
    }
    all
}

/// The offset a location ends in: `0x20`, `offset:0x20`, `offset:32`,
/// `archive:a.js:0x20` or `archive:a.json:offset:32`.
fn trailing_offset(location: &str) -> Option<usize> {
    let (before, last) = location.rsplit_once(':').unwrap_or(("", location));
    match last.strip_prefix("0x") {
        Some(hex) => usize::from_str_radix(hex, 16).ok(),
        None if before.ends_with("offset") => last.parse().ok(),
        None => None,
    }
}

const fn in_base64(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
}

/// The line that holds `value` in what the base64 text at `start` decodes to.
fn decoded(path: &str, source: &Source, start: usize, value: &str) -> Option<Candidate> {
    // A layer can be recorded where the statement that holds the blob starts.
    let near = (source.bytes.get(start..)?).iter().take(SLACK + BLOB);
    let near: Vec<bool> = near.map(in_base64).collect();
    let start = start
        + near
            .windows(BLOB)
            .position(|run| run.iter().all(|b| *b))
            .unwrap_or(0);
    let rest = source.bytes.get(start..)?;
    let len = rest
        .iter()
        .position(|b| !in_base64(b))
        .unwrap_or(rest.len());
    let mut text = STANDARD_NO_PAD.decode(rest.get(..len)?).ok()?;
    let mut hidden = vec![Hidden::Base64];
    if text.starts_with(&[0x1f, 0x8b]) {
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(text.as_slice())
            .take(MAX_DECODED)
            .read_to_end(&mut plain)
            .ok()?;
        text = plain;
        hidden.push(Hidden::Gzip);
    }
    // The padding is part of what a reader must copy.
    let padding = rest[len..].iter().take_while(|&&b| b == b'=').count();
    let at = memchr::memmem::find(&text, value.as_bytes())?;
    let from = memchr::memrchr(b'\n', &text[..at]).map_or(0, |end| end + 1);
    let to = memchr::memchr(b'\n', &text[at..]).map_or(text.len(), |end| at + end);
    let (index, line) = source.line(start);
    let shown = String::from_utf8_lossy(&text[from..to]);
    Some(Candidate {
        quote: Quote {
            path: carrier(path).to_owned(),
            place: if source.binary {
                Place::Offset(start)
            } else if line.len() <= WHOLE {
                Place::Line(index + 1)
            } else {
                Place::Column(index + 1, start - line.start + 1)
            },
            text: shown.trim().trim_start_matches("- ").to_owned(),
            hidden,
            was: None,
            lacking: Vec::new(),
            bytes: start..start + len + padding,
        },
        telling: DECODED_TELLING,
        word: shown.trim().to_owned(),
        order: from,
    })
}

/// Where a parsed value that is recorded by its key alone is, when the file says
/// it once, on a line that names the key.
fn keyed(bytes: &[u8], evidence: &Evidence) -> Option<Range<usize>> {
    let path = evidence.location.as_deref()?.strip_prefix("value:")?;
    let key = path.rsplit('.').next()?.split('[').next()?;
    let value = evidence.value.as_bytes();
    let mut all = memchr::memmem::find_iter(bytes, value);
    let (Some(at), None) = (all.next(), all.next()) else {
        return None;
    };
    let start = memchr::memrchr(b'\n', &bytes[..at]).map_or(0, |end| end + 1);
    (!key.is_empty() && holds(&bytes[start..at], key.as_bytes())).then(|| at..at + value.len())
}

/// The part of `matched` that is on each line.
fn lines(bytes: &[u8], matched: Range<usize>) -> impl Iterator<Item = Range<usize>> {
    let mut start = matched.start;
    bytes[matched]
        .split(|b| *b == b'\n')
        .map(move |line| {
            let range = start..start + line.len();
            start = range.end + 1;
            range
        })
        .filter(|range| !range.is_empty())
}

/// What a list of character codes that starts in `matched` spells.
fn spelled(path: &str, source: &Source, matched: &Range<usize>) -> Option<Candidate> {
    /// The fewest codes that are taken for text, and not for numbers.
    const FEWEST: usize = 8;
    let bytes = source.bytes.get(matched.start..)?;
    let digit = |b: &u8| b.is_ascii_digit();
    let mut at = 0;
    while at < matched.len() {
        at += bytes[at..].iter().position(digit)?;
        let (start, mut end, mut text) = (at, at, String::new());
        loop {
            let len = bytes[at..].iter().take_while(|b| digit(b)).count();
            let code = (bytes.get(at..at + len))
                .and_then(|code| std::str::from_utf8(code).ok()?.parse::<u8>().ok())
                .filter(|code| matches!(code, b' '..=b'~'));
            at += len;
            let Some(code) = code else { break };
            text.push(char::from(code));
            end = at;
            let space = |b: &&u8| b.is_ascii_whitespace();
            at += bytes[at..].iter().take_while(space).count();
            if bytes.get(at) != Some(&b',') {
                break;
            }
            at += 1;
            at += bytes[at..].iter().take_while(space).count();
        }
        let said = |c: &char| c.is_ascii_alphanumeric() || " ./:_-".contains(*c);
        let letters = text.chars().filter(char::is_ascii_alphabetic).count();
        if text.len() < FEWEST
            || letters * 2 < text.len()
            || text.chars().filter(said).count() * 10 < text.len() * 9
            // A table of every character spells nothing.
            || text.as_bytes().windows(4).any(|run| run.windows(2).all(|two| two[1] == two[0] + 1))
        {
            continue;
        }
        let start = matched.start + start;
        let (index, line) = source.line(start);
        return Some(Candidate {
            quote: Quote {
                path: carrier(path).to_owned(),
                place: if line.len() <= WHOLE {
                    Place::Line(index + 1)
                } else {
                    Place::Column(index + 1, start - line.start + 1)
                },
                text: text.clone(),
                hidden: vec![Hidden::Codes],
                was: None,
                lacking: Vec::new(),
                bytes: start..matched.start + end,
            },
            telling: DECODED_TELLING,
            word: text,
            order: 0,
        });
    }
    None
}

/// The words of `text` that someone chose: not ones a minifier made up, a
/// language requires or an encoder put out.
fn words(text: &str) -> impl Iterator<Item = &str> {
    const LANGUAGE: [&str; 22] = [
        "function",
        "return",
        "const",
        "while",
        "true",
        "false",
        "async",
        "await",
        "this",
        "null",
        "void",
        "else",
        "typeof",
        "undefined",
        "value",
        "import",
        "export",
        "require",
        "default",
        "var",
        "let",
        "new",
    ];
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "_./:%$-".contains(c)))
        .map(|word| word.trim_matches(|c| ".:-".contains(c)))
        .filter(|word| {
            word.len() > 2
                && (word.len() >= LONG_WORD
                    || 2 * word.bytes().filter(u8::is_ascii_alphabetic).count() > word.len())
                && !word.starts_with("0x")
                && !word.contains("_0x")
                && !LANGUAGE.contains(word)
                && !word.to_ascii_lowercase().contains("abcdefgh")
                && !is_encoded(word)
        })
}

/// Whether `word` changes case, or from letters to digits, too often to have
/// been written by a person.
fn is_encoded(word: &str) -> bool {
    let changes = word
        .as_bytes()
        .windows(2)
        .filter(|pair| {
            (pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
                || (pair[0].is_ascii_alphabetic() && pair[1].is_ascii_digit())
        })
        .count();
    changes > 1 && changes * 4 > word.len()
}

/// Whether `text` is a URL, or a host and a path.
fn names_host(text: &str) -> bool {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let host = rest.split(['/', '?', ':']).next().unwrap_or_default();
    let top = host.rsplit('.').next().unwrap_or_default();
    (text.contains("://") || rest.contains('/'))
        && host.contains('.')
        && top.len() > 1
        && top.bytes().all(|b| b.is_ascii_lowercase())
        && (host.split('.')).all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The command of the npm install hook that `kv` adds, if it is one.
#[must_use]
pub fn added_hook(kv: &cleave::types::KvChange) -> Option<(&str, &str)> {
    let hook = kv.path.strip_prefix("npm.scripts.")?;
    matches!(
        hook,
        "preinstall" | "install" | "postinstall" | "prepare" | "prepublish"
    )
    .then_some((hook, kv.value.as_str()?))
}

/// The changed file that an install hook new to `manifest` names. Only a
/// literal name relative to the manifest is followed. This is for display, and
/// never a reason to raise a verdict.
#[must_use]
pub fn hook_target<'a>(manifest: &str, files: &'a [FileDiffEntry]) -> Option<&'a str> {
    let file = files.iter().find(|f| diff_path(&f.path) == manifest)?;
    let directory = manifest
        .rfind('/')
        .and_then(|end| manifest.get(..=end))
        .unwrap_or_default();
    let tokens: HashSet<_> = file
        .scopes
        .kv
        .as_ref()?
        .added
        .iter()
        .filter_map(added_hook)
        .flat_map(|(_, command)| command.split_ascii_whitespace().skip(1))
        .take(32)
        .map(|token| token.strip_prefix("./").unwrap_or(token))
        .collect();
    files.iter().find_map(|f| {
        let path = diff_path(&f.path);
        (matches!(f.status, FileStatus::Added | FileStatus::Changed)
            && path != manifest
            && tokens.contains(path.strip_prefix(directory)?))
        .then_some(path)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn source(text: &str) -> Source {
        Source::new(text.as_bytes().to_vec())
    }

    fn quoted(text: &str, part: &str) -> (Place, String) {
        let at = text.find(part).unwrap();
        let (place, bytes) = source(text).excerpt(&(at..at + part.len()));
        (place, text.get(bytes).unwrap().to_owned())
    }

    #[test]
    fn a_short_line_is_quoted_whole_and_a_long_one_by_the_statement() {
        let text = "first\n    send(token);\nlast";
        assert_eq!(
            quoted(text, "token"),
            (Place::Line(2), "send(token);".into())
        );
        let pad = "a=1;".repeat(100);
        let long = format!("x\n{pad}if(process.env.GUARD)return!0x1;{pad}");
        let (place, text) = quoted(&long, "GUARD");
        assert_eq!(place, Place::Column(2, 401));
        assert_eq!(text, "if(process.env.GUARD)return!0x1;");
        // A break inside brackets is not the end of the entry.
        let long = format!("{pad}'token':/gh[op]_[A-Za-z0-9]{{36}}/g,'next':1,{pad}");
        assert_eq!(
            quoted(&long, "gh[op]_").1,
            "'token':/gh[op]_[A-Za-z0-9]{36}/g"
        );
    }

    #[test]
    fn a_hidden_run_is_quoted_to_its_end() {
        let hidden = "\u{e0101}".repeat(500);
        let line = format!("const a = 1;{}eval(s(`{hidden}`));", ";".repeat(200));
        let at = line.find("eval(").unwrap();
        let (_, range) = source(&line).excerpt(&(at..at + 5));
        assert_eq!(line.get(range), Some(&*format!("eval(s(`{hidden}")));
    }

    #[test]
    fn a_value_must_be_where_it_was_recorded_or_right_beside_it() {
        let text = format!("\"preinstall\": \"node a.js\"\n{}node a.js", " ".repeat(99));
        let source = source(&text);
        assert_eq!(source.locate(b"node a.js", 0), Some(15));
        assert_eq!(source.locate(b"node a.js", 15), Some(15));
        // The match further on is on another line.
        assert_eq!(source.locate(b"node b.js", 0), None);
        assert_eq!(source.locate(b"node a.js", 30), None);
        assert_eq!(source.locate(b"node a.js", 9999), None);
    }

    #[test]
    fn only_words_that_someone_chose_are_telling() {
        let all = |text: &'static str| words(text).collect::<Vec<_>>();
        assert_eq!(
            all("function _0x3e037c(ab){process.env['AWS_SECRET_ACCESS_KEY']}"),
            ["process.env", "AWS_SECRET_ACCESS_KEY"]
        );
        assert_eq!(
            all("createOrUpdateFileContents"),
            ["createOrUpdateFileContents"]
        );
        for encoded in ["DxbKyxrLvgfYyMfSBa", "Ahr0Chm6lY9ZAwDUAw4UE1jLz2LVBN0"] {
            assert!(all(encoded).is_empty(), "{encoded}");
        }
        assert!(all("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz").is_empty());
    }

    #[test]
    fn hidden_text_is_quoted_as_what_it_says() {
        use std::io::Write as _;
        let plain = "steps:\n  - uses: upload\n    secrets: ${{ toJSON(secrets) }}\n";
        let mut zipped = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        zipped.write_all(plain.as_bytes()).unwrap();
        let blob = base64::engine::general_purpose::STANDARD.encode(zipped.finish().unwrap());
        let text = format!("const a = '{blob}';\n");
        let found = decoded("a.js##base64@0xb", &source(&text), 11, "toJSON(secrets)").unwrap();
        assert_eq!(found.quote.path, "a.js");
        assert_eq!(found.quote.text, "secrets: ${{ toJSON(secrets) }}");
        assert_eq!(found.quote.hidden, [Hidden::Base64, Hidden::Gzip]);
        // The bytes are what a reader decodes, padding and all.
        assert_eq!(text.get(found.quote.bytes), Some(blob.as_str()));
        // Recorded where the statement starts, it is the same blob.
        let found = decoded("a.js##base64-obf@0x0", &source(&text), 0, "toJSON(secrets)").unwrap();
        assert_eq!(text.get(found.quote.bytes), Some(blob.as_str()));
        assert!(decoded("a.js", &source(&text), 11, "absent").is_none());
        assert!(decoded("a.js", &source(&text), 9999, "absent").is_none());
    }

    #[test]
    fn a_host_needs_a_path_or_a_scheme() {
        for text in ["https://a.example.com", "files.example.com/api/v1"] {
            assert!(names_host(text), "{text}");
        }
        for text in [
            "example.com",
            "/usr/lib/a.so",
            "https://H",
            "a b.c/d",
            "1.2/3",
            "%s.com/a",
        ] {
            assert!(!names_host(text), "{text}");
        }
    }

    #[test]
    fn offsets_are_read_from_every_way_they_are_written() {
        for (location, offset) in [
            ("0x20", Some(32)),
            ("offset:0x20", Some(32)),
            ("offset:32", Some(32)),
            ("archive:a.js:0x20", Some(32)),
            ("value:macho.file_type", None),
            ("import", None),
        ] {
            assert_eq!(trailing_offset(location), offset, "{location}");
        }
    }

    #[test]
    fn only_a_changed_script_relative_to_the_manifest_can_follow_a_hook() -> anyhow::Result<()> {
        let mut files: Vec<FileDiffEntry> = serde_json::from_value(serde_json::json!([
            {"path":"<root>!!pkg/manifest", "status":"changed", "scopes":{"kv":{"added":[
                {"path":"npm.scripts.install","value":"runner ./entry"},
                {"path":"npm.scripts.test","value":"runner unrelated"}
            ]}}},
            {"path":"<root>!!other/entry","status":"added","scopes":{}},
            {"path":"<root>!!pkg/unrelated","status":"added","scopes":{}},
            {"path":"<root>!!pkg/entry","status":"added","scopes":{}}
        ]))?;
        assert_eq!(hook_target("pkg/manifest", &files), Some("pkg/entry"));
        files.pop();
        assert_eq!(hook_target("pkg/manifest", &files), None);
        Ok(())
    }
}
