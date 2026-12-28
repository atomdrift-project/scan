//! Debian's AR envelope carries separate control and data tar archives.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use anyhow::Result;
use cleave::ArchiveMembers;

const MAX_PART_BYTES: u64 = 512 * 1024 * 1024;

pub(super) struct Deb(BTreeMap<&'static str, Part>);

struct Part {
    members: ArchiveMembers,
    _file: tempfile::NamedTempFile,
}

impl Deb {
    pub(super) fn open(path: &Path, old: Option<&Self>) -> Result<Option<Self>> {
        let mut input = BufReader::new(File::open(path)?);
        if !input.fill_buf()?.starts_with(b"!<arch>\n") {
            return Ok(None);
        }
        let mut ar = ar::Archive::new(input);
        let Some(Ok(marker)) = ar.next_entry() else {
            return Ok(None);
        };
        if marker.header().identifier() != b"debian-binary" {
            return Ok(None);
        }
        drop(marker);

        let mut parts = BTreeMap::new();
        while let Some(Ok(mut entry)) = ar.next_entry() {
            let name = entry.header().identifier();
            let prefix = ["control", "data"].into_iter().find(|prefix| {
                name.strip_prefix(prefix.as_bytes()).is_some_and(|ext| {
                    matches!(
                        ext,
                        b".tar" | b".tar.gz" | b".tar.xz" | b".tar.zst" | b".tar.bz2"
                    )
                })
            });
            let Some(prefix) = prefix else { continue };
            if parts.contains_key(prefix) || entry.header().size() > MAX_PART_BYTES {
                continue;
            }
            let mut file = tempfile::NamedTempFile::new()?;
            io::copy(&mut entry, &mut file)?;
            let members = match old.and_then(|package| package.0.get(prefix)) {
                Some(previous) => ArchiveMembers::open_comparing(file.path(), &previous.members)?,
                None => ArchiveMembers::open(file.path())?,
            };
            if let Some(members) = members {
                parts.insert(
                    prefix,
                    Part {
                        members,
                        _file: file,
                    },
                );
            }
        }
        Ok(Some(Self(parts)))
    }

    pub(super) fn names(&self) -> impl Iterator<Item = String> + '_ {
        self.0.iter().flat_map(|(prefix, part)| {
            part.members
                .names()
                .into_iter()
                .filter(|name| !name.ends_with('/') && !name.contains('!'))
                .map(move |name| format!("{prefix}/{name}"))
        })
    }

    pub(super) fn member(&self, path: &str) -> Result<Option<Cow<'_, [u8]>>> {
        let Some((prefix, name)) = path.split_once('/') else {
            return Ok(None);
        };
        self.0
            .get(prefix)
            .map_or(Ok(None), |part| part.members.member_view(name))
    }

    pub(super) fn same_member(&self, path: &str, other: &Self) -> bool {
        let Some((prefix, name)) = path.split_once('/') else {
            return false;
        };
        let (Some(old), Some(new)) = (self.0.get(prefix), other.0.get(prefix)) else {
            return false;
        };
        old.members.same_member(name, &new.members, name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_members_use_cleave_paths() -> Result<()> {
        let mut file = tempfile::NamedTempFile::new()?;
        {
            let mut ar = ar::Builder::new(file.as_file_mut());
            ar.append(
                &ar::Header::new(b"debian-binary".to_vec(), 4),
                &b"2.0\n"[..],
            )?;
            for (part, name, content) in [
                ("control.tar", "postinst", &b"#!/bin/sh\ntrue\n"[..]),
                ("data.tar", "usr/share/example", &b"example\n"[..]),
            ] {
                let mut tar = tar::Builder::new(Vec::new());
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o644);
                header.set_size(content.len() as u64);
                tar.append_data(&mut header, name, content)?;
                let bytes = tar.into_inner()?;
                ar.append(
                    &ar::Header::new(part.as_bytes().to_vec(), bytes.len() as u64),
                    bytes.as_slice(),
                )?;
            }
        }
        let deb = Deb::open(file.path(), None)?
            .ok_or_else(|| anyhow::anyhow!("missing Debian archive"))?;
        assert_eq!(
            deb.names().collect::<Vec<_>>(),
            ["control/postinst", "data/usr/share/example"]
        );
        assert_eq!(
            deb.member("control/postinst")?.as_deref(),
            Some(&b"#!/bin/sh\ntrue\n"[..])
        );
        assert!(deb.member("data/postinst")?.is_none());
        Ok(())
    }
}
