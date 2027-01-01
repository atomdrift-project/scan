//! Rebuilds what a release changed as a package of its own format. A gem's
//! changes are a gem and npm's are an npm package, so the rules and the model
//! read them as they read the release.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::path::{Component, Path, PathBuf};

use anyhow::Result;
use filefacts::{ArchiveFormat, Compression, FileType};

use crate::MEMBER;

/// One member by its path in the comparison (`data.tar.gz!!lib/a.rb`).
pub(crate) type Member = (String, Vec<u8>);

/// The container [`package`] would write for `kind`, if it can.
fn container(kind: FileType) -> Option<(ArchiveFormat, Compression)> {
    let container = kind.container()?;
    let known = matches!(
        (container.archive, container.compression),
        (ArchiveFormat::Zip, _) | (ArchiveFormat::Tar, Compression::None | Compression::Gzip)
    );
    known.then_some((container.archive, container.compression))
}

/// Whether [`package`] can write `kind`.
pub(crate) fn writes(kind: FileType) -> bool {
    container(kind).is_some()
}

/// A plain container says nothing of what it holds, unlike a gem or a wheel.
pub(crate) fn is_plain(kind: FileType) -> bool {
    matches!(kind, FileType::Zip | FileType::Tar | FileType::TarGz)
}

/// The manifest that makes `kind` what it is, given one of its members.
/// Formats whose manifest names the version always change it.
pub(crate) fn manifest(kind: FileType, member: &str) -> Option<String> {
    let beside = |name: &str| {
        let (top, _) = member.split_once('/')?;
        Some(format!("{top}/{name}"))
    };
    match kind {
        FileType::Npm => beside("package.json"),
        FileType::Crate => beside("Cargo.toml"),
        FileType::Vsix => Some("extension/package.json".to_owned()),
        FileType::Gem => Some(format!("metadata.gz{MEMBER}metadata")),
        _ => None,
    }
}

/// `members` in a container of `kind`, with the archives inside it rebuilt.
/// An archive listed both whole and by its members is rebuilt from the
/// members, since only they tell what changed.
///
/// # Errors
/// When a member's name or size does not fit the format.
pub(crate) fn package(kind: FileType, members: Vec<Member>) -> Result<Vec<u8>> {
    let mut plain: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    let mut nested: BTreeMap<String, Vec<Member>> = BTreeMap::new();
    for (path, bytes) in members {
        if let Some((container, inner)) = path.split_once(MEMBER) {
            let group = nested.entry(container.to_owned()).or_default();
            group.push((inner.to_owned(), bytes));
        } else {
            // Of two members with one name, either will do.
            plain.insert(contained(&path), bytes);
        }
    }
    for (container, mut group) in nested {
        let name = contained(&container);
        let inner = filefacts::fileid::detect_path(&name)
            .map_or(FileType::Unknown, |found| found.file_type);
        if inner == FileType::Gz && group.len() == 1 && !group[0].0.contains(MEMBER) {
            plain.insert(name, gzip(&group.remove(0).1)?);
        } else if writes(inner) {
            plain.insert(name, package(inner, group)?);
        } else if !plain.contains_key(&name) {
            // No writer for this one, and no copy of it: keep its members.
            for (inner, bytes) in group {
                let path = format!("{container}/{}", inner.replace(MEMBER, "/"));
                plain.insert(contained(&path), bytes);
            }
        }
    }
    match container(kind) {
        Some((ArchiveFormat::Zip, _)) => zip(&plain),
        Some((_, Compression::Gzip)) => gzip(&tar(&plain)?),
        _ => tar(&plain),
    }
}

/// The names are the artifact's. None is to lead out of the archive.
fn contained(path: &str) -> PathBuf {
    Path::new(path)
        .components()
        .filter(|part| matches!(part, Component::Normal(_)))
        .collect()
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    out.write_all(bytes)?;
    Ok(out.finish()?)
}

fn tar(entries: &BTreeMap<PathBuf, Vec<u8>>) -> Result<Vec<u8>> {
    let mut archive = tar::Builder::new(Vec::new());
    for (name, bytes) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        archive.append_data(&mut header, name, bytes.as_slice())?;
    }
    Ok(archive.into_inner()?)
}

fn zip(entries: &BTreeMap<PathBuf, Vec<u8>>) -> Result<Vec<u8>> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default().compression_level(Some(1));
    for (name, bytes) in entries {
        archive.start_file(name.to_string_lossy(), options)?;
        archive.write_all(bytes)?;
    }
    Ok(archive.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    fn member(path: &str, text: &str) -> Member {
        (path.to_owned(), text.as_bytes().to_vec())
    }

    fn untar(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
        tar::Archive::new(bytes)
            .entries()?
            .map(|entry| {
                let mut entry = entry?;
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                Ok((entry.path()?.to_string_lossy().into_owned(), bytes))
            })
            .collect()
    }

    fn gunzip(bytes: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn a_gem_is_rebuilt_with_the_archives_inside_it() -> Result<()> {
        let gem = package(
            FileType::Gem,
            vec![
                member("metadata.gz!!metadata", "name: a"),
                member("data.tar.gz!!lib/a.rb", "require 'b'"),
                member("data.tar.gz!!lib/b.rb", "b"),
            ],
        )?;
        let outer = untar(&gem)?;
        let names: Vec<_> = outer.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["data.tar.gz", "metadata.gz"]);
        assert_eq!(gunzip(&outer[1].1)?, b"name: a");
        let data = untar(&gunzip(&outer[0].1)?)?;
        assert_eq!(data[0], member("lib/a.rb", "require 'b'"));
        assert_eq!(data[1].0, "lib/b.rb");
        Ok(())
    }

    #[test]
    fn a_rebuilt_package_is_recognized_as_its_own_format() -> Result<()> {
        let npm = package(
            FileType::Npm,
            vec![member(
                "package/package.json",
                r#"{"name":"a","version":"1.0.0"}"#,
            )],
        )?;
        let found = FileType::from_label("npm");
        let name = Path::new("a-1.0.0.tgz");
        assert_eq!(
            filefacts::fileid::detect(name, &npm).map(|d| d.file_type),
            found
        );
        let zipped = package(FileType::Zip, vec![member("a/b.php", "<?php")])?;
        let mut zipped = zip::ZipArchive::new(Cursor::new(zipped))?;
        assert_eq!(zipped.by_index(0)?.name()?, "a/b.php");
        Ok(())
    }

    #[test]
    fn a_member_cannot_name_a_path_outside_the_package() -> Result<()> {
        let bytes = package(
            FileType::Tar,
            vec![member("../../etc/x", "x"), member("/y", "y")],
        )?;
        let names: Vec<_> = untar(&bytes)?.into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["etc/x", "y"]);
        Ok(())
    }

    #[test]
    fn a_name_given_twice_is_written_once() -> Result<()> {
        let zipped = package(
            FileType::Whl,
            vec![
                member("lib/a.jar", "the whole jar"),
                member("lib/a.jar!!B.class", "changed"),
                member("x", "1"),
                member("./x", "2"),
            ],
        )?;
        let mut zipped = zip::ZipArchive::new(Cursor::new(zipped))?;
        assert_eq!(zipped.len(), 2);
        let mut jar = Vec::new();
        zipped.by_name("lib/a.jar")?.read_to_end(&mut jar)?;
        let mut jar = zip::ZipArchive::new(Cursor::new(jar))?;
        assert_eq!(jar.by_index(0)?.name()?, "B.class");
        Ok(())
    }

    #[test]
    fn members_of_a_container_without_a_writer_are_kept() -> Result<()> {
        let bytes = package(FileType::Tar, vec![member("a.7z!!b/c.js", "c()")])?;
        assert_eq!(untar(&bytes)?, [member("a.7z/b/c.js", "c()")]);
        Ok(())
    }
}
