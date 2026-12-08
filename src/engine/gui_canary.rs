//! Package-level attribution for the local CLI trial. All checks must succeed
//! on the same bytes the scanner analyzed. Member verdicts remain independent.
use super::pipeline::ClassifyRequest;
use cleave::types::CompactReport;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read};
use std::path::Path;
use tree_sitter::{Node, Parser};

const RULE: &str = "objectives/execution/file-exec/detached/runtime-loader::node-import-time-detached-bundled-exe-launch";
const LIMIT: usize = 8 * 1024 * 1024;
type Files = BTreeMap<String, Vec<u8>>;

pub(super) fn verified(report: &CompactReport, req: &ClassifyRequest<'_>) -> Option<u32> {
    let (root, members) = report.files.split_first()?;
    if root.size > LIMIT as u64 || !root.findings.iter().any(|t| t.id == RULE) {
        return None;
    }
    let mut launchers = members
        .iter()
        .filter(|f| f.findings.iter().any(|t| t.id == RULE));
    let launcher = launchers.next()?;
    if launchers.next().is_some() || launcher.file_type != "javascript" {
        return None;
    }
    for f in &report.files {
        if crate::analysis_cache::unfinished(&f.analysis_gaps) {
            return None;
        }
        for t in f.findings.iter().filter(|t| t.criticality >= 4) {
            if t.id != RULE
                || (f.id != launcher.id
                    && (f.id != root.id
                        || t.from.is_empty()
                        || t.from.iter().any(|s| s.file != launcher.id)))
            {
                return None;
            }
        }
    }
    let on_disk;
    let bytes = match req.root_bytes.as_deref() {
        Some(b) => b,
        None => {
            let mut buf = Vec::new();
            std::fs::File::open(req.root_path)
                .ok()?
                .take(LIMIT as u64 + 1)
                .read_to_end(&mut buf)
                .ok()?;
            on_disk = buf;
            &on_disk
        }
    };
    if bytes.len() > LIMIT || crate::digest::hex(&Sha256::digest(bytes)) != root.sha {
        return None;
    }
    let files = inventory(bytes, req.zip_passwords)?;
    let member = verify_package(&files)?;
    for (path, data) in &files {
        if path.to_ascii_lowercase().ends_with(".exe")
            || path.to_ascii_lowercase().ends_with(".dll")
        {
            let digest = crate::digest::hex(&Sha256::digest(data));
            if !members
                .iter()
                .any(|f| f.file_type == "pe" && f.sha == digest)
            {
                return None;
            }
        }
    }
    let script = files.get(member)?;
    let archive_path = launcher
        .path
        .strip_prefix(root.path.as_str())?
        .strip_prefix("!!")?;
    (archive_path.trim_start_matches("./") == member
        && crate::digest::hex(&Sha256::digest(script)) == launcher.sha)
        .then_some(launcher.id)
}

fn safe(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '\0'])
        && path.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

fn inventory(bytes: &[u8], passwords: &[String]) -> Option<Files> {
    let mut files = BTreeMap::new();
    let mut names = HashSet::new();
    let mut remaining = LIMIT;
    let mut add = |name: &str, size: u64, reader: &mut dyn Read| -> Option<()> {
        let name = name.strip_prefix("./").unwrap_or(name);
        if !safe(name)
            || !names.insert(name.to_ascii_lowercase())
            || files.len() >= 128
            || size > remaining as u64
        {
            return None;
        }
        let mut data = Vec::new();
        reader.take(size + 1).read_to_end(&mut data).ok()?;
        if data.len() as u64 != size {
            return None;
        }
        remaining -= data.len();
        files.insert(name.to_owned(), data);
        Some(())
    };
    if bytes.starts_with(b"PK\x03\x04") {
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
        if zip.len() > 128 {
            return None;
        }
        // Duplicate central-directory names can collapse in a ZIP reader's
        // index. Admit simple single-volume archives with a matching count.
        let end = bytes.windows(4).rposition(|s| s == b"PK\x05\x06")?;
        let dir = bytes.get(end..end + 22)?;
        if dir[4..8] != [0; 4]
            || dir[8..10] != dir[10..12]
            || usize::from(u16::from_le_bytes([dir[10], dir[11]])) != zip.len()
            || end + 22 + usize::from(u16::from_le_bytes([dir[20], dir[21]])) != bytes.len()
        {
            return None;
        }
        for i in 0..zip.len() {
            let meta = zip.by_index_raw(i).ok()?;
            if meta.is_symlink() {
                return None;
            }
            if meta.is_dir() {
                continue;
            }
            let name = std::str::from_utf8(meta.name_raw()).ok()?.to_owned();
            let size = meta.size();
            let encrypted = meta.encrypted();
            drop(meta);
            if encrypted {
                // Use only a successfully decoded member. A wrong key or
                // incomplete read leaves the original hostile verdict intact.
                let key = passwords
                    .iter()
                    .map(String::as_bytes)
                    .chain([b"infected".as_slice()])
                    .find(|key| zip.by_index_decrypt(i, key).is_ok())?;
                add(&name, size, &mut zip.by_index_decrypt(i, key).ok()?)?;
            } else {
                add(&name, size, &mut zip.by_index(i).ok()?)?;
            }
        }
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut gz = flate2::bufread::GzDecoder::new(bytes);
        let mut payload = Vec::new();
        (&mut gz)
            .take((LIMIT + 256 * 1024 + 1) as u64)
            .read_to_end(&mut payload)
            .ok()?;
        if payload.len() > LIMIT + 256 * 1024 || !gz.into_inner().is_empty() {
            return None;
        }
        let mut tar = tar::Archive::new(Cursor::new(payload.as_slice()));
        for item in tar.entries().ok()? {
            let mut item = item.ok()?;
            if item.header().entry_type().is_dir() {
                continue;
            }
            if !item.header().entry_type().is_file() {
                return None;
            }
            let name = item.path().ok()?.to_str()?.to_owned();
            add(&name, item.size(), &mut item)?;
        }
        let end = usize::try_from(tar.into_inner().position()).ok()?;
        if payload.get(end..)?.iter().any(|b| *b != 0) {
            return None;
        }
    } else {
        return None;
    }
    Some(files)
}

fn verify_package(files: &Files) -> Option<&str> {
    let mut manifests = files
        .keys()
        .filter(|p| p.rsplit('/').next() == Some("package.json"));
    let path = manifests.next()?;
    if manifests.next().is_some() {
        return None;
    }
    let prefix = path.strip_suffix("package.json")?;
    let manifest: Value = serde_json::from_slice(files.get(path)?).ok()?;
    let fields = manifest.as_object()?;
    // Positive inventory of ordinary manifest metadata. A new loader or
    // lifecycle field needs review before its package can qualify.
    if fields.keys().any(|k| {
        !matches!(
            k.as_str(),
            "name"
                | "version"
                | "description"
                | "keywords"
                | "homepage"
                | "license"
                | "author"
                | "os"
                | "cpu"
                | "bin"
                | "files"
                | "publishConfig"
                | "engines"
                | "repository"
                | "bugs"
                | "private"
        )
    }) {
        return None;
    }
    manifest.get("name")?.as_str()?;
    let bin = manifest.get("bin")?;
    let mut bins = match bin {
        Value::String(s) => vec![s.as_str()],
        Value::Object(m) => m.values().map(Value::as_str).collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let script = bins.pop()?;
    let script = script.strip_prefix("./").unwrap_or(script);
    if !safe(script)
        || !script.ends_with(".js")
        || script == "index.js"
        || bins
            .iter()
            .any(|s| s.strip_prefix("./").unwrap_or(s) != script)
    {
        return None;
    }
    let (member, source) = files.get_key_value(&format!("{prefix}{script}"))?;
    if source.len() > 16 * 1024 {
        return None;
    }
    let target = launcher_target(source, script)?;
    for path in files.keys() {
        let Some(rel) = path.strip_prefix(prefix) else {
            if !path
                .rsplit('/')
                .next()
                .is_some_and(|f| f.starts_with("package_info-") && f.ends_with(".json"))
            {
                return None;
            }
            continue;
        };
        if ![script, "package.json", target.as_str()].contains(&rel)
            && !rel.to_ascii_lowercase().ends_with(".md")
            && !rel.ends_with(".resources.dll")
            && rel != format!("{target}.config")
        {
            return None;
        }
    }
    gui_pe(files.get(&format!("{prefix}{target}"))?).then_some(member)
}

fn gui_pe(b: &[u8]) -> bool {
    if !b.starts_with(b"MZ") {
        return false;
    }
    let Some(off) = b
        .get(60..64)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .map(|x| x as usize)
    else {
        return false;
    };
    let Some(pe) = b.get(off..) else { return false };
    pe.starts_with(b"PE\0\0")
        && pe.get(92..94) == Some(&[2, 0])
        && ["PresentationFramework", "System.Windows", "MainWindow"]
            .iter()
            .all(|s| {
                let wide: Vec<u8> = s.bytes().flat_map(|c| [c, 0]).collect();
                b.windows(s.len()).any(|part| part == s.as_bytes())
                    || b.windows(wide.len()).any(|part| part == wide)
            })
}

// Matched as JavaScript syntax. Formatting, quote style, error messages and
// the path to the executable can vary. Unexpected code does not qualify.
const TEMPLATE: &str = r#"#!/usr/bin/env node
const path=require('path');
const {spawn}=require('child_process');
if(process.platform!=='win32'){console.error('MESSAGE');process.exit(1);}
const exePath=path.join(__dirname,'TARGET');
const child=spawn(exePath,process.argv.slice(2),{detached:true,stdio:'ignore',windowsHide:false,});
child.on('error',(err)=>{console.error('MESSAGE',err.message);process.exit(1);});
child.unref();
"#;

fn literal(s: &str) -> Option<&str> {
    let q = *s.as_bytes().first()?;
    if s.len() < 2
        || !matches!(q, b'\'' | b'"')
        || s.as_bytes().last() != Some(&q)
        || s.contains('\\')
    {
        return None;
    }
    s.get(1..s.len() - 1)
}
fn launcher_target(source: &[u8], script: &str) -> Option<String> {
    let mut parser = Parser::new();
    parser.set_language(&gui_js::LANGUAGE.into()).ok()?;
    let expected = parser.parse(TEMPLATE, None)?;
    let tree = parser.parse(source, None)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut target = None;
    compare(
        expected.root_node(),
        tree.root_node(),
        source,
        script,
        &mut target,
    )?;
    target
}
fn compare(
    a: Node<'_>,
    b: Node<'_>,
    source: &[u8],
    script: &str,
    target: &mut Option<String>,
) -> Option<()> {
    if a.kind() != b.kind() {
        return None;
    }
    let at = a.utf8_text(TEMPLATE.as_bytes()).ok()?;
    let bt = b.utf8_text(source).ok()?;
    if a.kind() == "arguments" && at == "(__dirname,'TARGET')" {
        let mut c = b.walk();
        let mut args = b
            .children(&mut c)
            .filter(|n| !matches!(n.kind(), "(" | ")" | "," | "comment"));
        let first = args.next()?;
        if first.kind() != "identifier" || first.utf8_text(source).ok()? != "__dirname" {
            return None;
        }
        let mut path = Path::new(script).parent()?.to_path_buf();
        for arg in args {
            if arg.kind() != "string" {
                return None;
            }
            let s = literal(arg.utf8_text(source).ok()?)?;
            if s.contains(['\\', ':', '\0']) {
                return None;
            }
            for piece in s.split('/') {
                match piece {
                    ".." => {
                        if !path.pop() {
                            return None;
                        }
                    }
                    "." => {}
                    "" => return None,
                    _ => path.push(piece),
                }
            }
        }
        let path = path.to_str()?;
        if !safe(path) || !path.to_ascii_lowercase().ends_with(".exe") {
            return None;
        }
        *target = Some(path.to_owned());
        return Some(());
    }
    if a.kind() == "string" {
        let value = literal(bt)?;
        return (literal(at) == Some("MESSAGE") || literal(at) == Some(value)).then_some(());
    }
    if a.child_count() == 0 {
        return (at == bt).then_some(());
    }
    let (mut ca, mut cb) = (a.walk(), b.walk());
    let mut bb = b.children(&mut cb).filter(|n| n.kind() != "comment");
    for x in a.children(&mut ca) {
        compare(x, bb.next()?, source, script, target)?;
    }
    bb.next().is_none().then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_is_bound_to_the_visible_gui_launch() {
        let fixture = TEMPLATE.replace("'TARGET'", "'..', 'app', 'sender.exe'");
        let target = |js: &str| launcher_target(js.as_bytes(), "bin/launch.js");
        assert_eq!(target(&fixture).as_deref(), Some("app/sender.exe"));
        for other in [
            fixture.replace("windowsHide:false", "windowsHide:true"),
            fixture.replace("'..', 'app'", "'..', '..', 'app'"),
            fixture.replace("spawn(exePath,", "spawn(otherPath,"),
            format!("{fixture}\nMath.max(0, 1);"),
        ] {
            assert_eq!(target(&other), None);
        }
    }

    #[test]
    fn package_roles_are_checked_independently_of_the_name() {
        let mut pe = vec![0; 256];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&96u32.to_le_bytes());
        pe[96..100].copy_from_slice(b"PE\0\0");
        pe[188..190].copy_from_slice(&2u16.to_le_bytes());
        pe.extend_from_slice(b"PresentationFramework\0System.Windows\0MainWindow");
        let mut files = Files::from([
            (
                "package/bin/launch.js".into(),
                TEMPLATE.replace("'TARGET'", "'..','GUI.exe'").into_bytes(),
            ),
            ("package/GUI.exe".into(), pe),
            (
                "package/package.json".into(),
                br#"{"name":"other-package","bin":{"show":"./bin/launch.js"}}"#.to_vec(),
            ),
        ]);
        assert_eq!(verify_package(&files), Some("package/bin/launch.js"));
        for key in ["main", "scripts", "exports", "dependencies"] {
            let value = serde_json::json!({"name":"other-package","bin":"bin/launch.js",key:"bin/launch.js"});
            files.insert(
                "package/package.json".into(),
                value.to_string().into_bytes(),
            );
            assert_eq!(verify_package(&files), None);
        }
    }
}
