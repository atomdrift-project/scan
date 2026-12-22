//! Recognizes a browser's cache entry, so nothing it names is followed.
//!
//! An entry is the browser's own copy of a download it already made, with the
//! URL it came from appended. Nothing such a file names is still to come. The
//! URL is the file itself, and the scripts, images and packages its content
//! names the browser fetched too, into entries of their own, or never will.
//! Following them downloads the cache a second time and asks other sites
//! about a visit that is over.
//!
//! Firefox's `cache2` is the store recognized. An entry there is the response
//! body, then a record of the request, then the body's length:
//!
//! ```text
//! body | hash u32 | hash u16 per 256 KiB of body | header | key NUL | elements | body length u32
//! ```
//!
//! All integers are big-endian. The header is eight `u32` words, its first the
//! format version and its seventh the key's length.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Body bytes covered by each 16-bit hash.
const CHUNK: u64 = 256 * 1024;
/// The eight header words.
const HEADER: usize = 32;
/// The longest record read. Observed records stay under 40 KiB, long
/// certificate chains included.
const MAX_RECORD: u64 = 256 * 1024;

/// Whether the file at `path` is an entry of a Firefox cache: named and placed
/// as Firefox does (`cache2/entries/<SHA-1 of the key, in hex>`) and ending in
/// the record Firefox writes. Both are asked for because either alone is easy
/// to imitate in a file sent to be scanned, and what passes is not followed.
///
/// A file that cannot be read is not one.
pub(super) fn is_entry(path: &Path) -> bool {
    let named = path.file_name().is_some_and(|name| {
        name.len() == 40 && name.as_encoded_bytes().iter().all(u8::is_ascii_hexdigit)
    });
    let mut above = path.ancestors().skip(1).filter_map(Path::file_name);
    if !named || above.next() != Some("entries".as_ref()) || above.next() != Some("cache2".as_ref())
    {
        return false;
    }
    File::open(path)
        .and_then(|mut file| ends_in_record(&mut file))
        .unwrap_or(false)
}

/// Whether `file` ends in a well-formed `cache2` record. Reads the final word
/// and then only the record, never the body.
fn ends_in_record<R: Read + Seek>(file: &mut R) -> std::io::Result<bool> {
    let len = file.seek(SeekFrom::End(0))?;
    let Some(word_at) = len.checked_sub(4) else {
        return Ok(false);
    };
    file.seek(SeekFrom::Start(word_at))?;
    let mut word = [0u8; 4];
    file.read_exact(&mut word)?;
    let body_len = u64::from(u32::from_be_bytes(word));
    let record_len = match word_at.checked_sub(body_len) {
        Some(record_len) if record_len <= MAX_RECORD => record_len,
        _ => return Ok(false),
    };
    file.seek(SeekFrom::Start(body_len))?;
    let mut record = Vec::new();
    file.take(record_len).read_to_end(&mut record)?;

    let word = |at: usize| {
        let bytes = record.get(at..)?.first_chunk()?;
        usize::try_from(u32::from_be_bytes(*bytes)).ok()
    };
    let well_formed = usize::try_from(4 + 2 * body_len.div_ceil(CHUNK))
        .ok()
        .and_then(|header| {
            let version = word(header)?;
            let key_len = word(header + 24)?;
            let key = record.get(header + HEADER..)?.get(..=key_len)?;
            let (&nul, key) = key.split_last()?;
            // A key is the request's URL behind its partition tags.
            Some(
                (1..=4).contains(&version)
                    && nul == 0
                    && key.contains(&b':')
                    && key.iter().all(u8::is_ascii_graphic),
            )
        });
    Ok(well_formed == Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A `cache2` entry holding `body`, as Firefox lays it out.
    fn entry(body: &[u8], key: &[u8]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend_from_slice(&[0x5a; 4]);
        out.extend(std::iter::repeat_n(
            0x5a,
            2 * body.len().div_ceil(256 * 1024),
        ));
        let key_len = u32::try_from(key.len()).expect("a short key");
        for word in [3, 1, 0, 0, 0, 0, key_len, 0] {
            out.extend_from_slice(&u32::to_be_bytes(word));
        }
        out.extend_from_slice(key);
        out.push(0);
        out.extend_from_slice(b"request-method\0GET\0response-head\0HTTP/2 200\r\n\0");
        out.extend_from_slice(
            &u32::try_from(body.len())
                .expect("a short body")
                .to_be_bytes(),
        );
        out
    }

    fn recorded(bytes: &[u8]) -> bool {
        ends_in_record(&mut Cursor::new(bytes)).expect("an in-memory read")
    }

    #[test]
    fn a_record_is_told_from_bytes_that_only_end_like_one() {
        let key = b"a,:https://example.com/app.js";
        assert!(recorded(&entry(b"console.log(1)\n", key)));
        // Bodies past one hashed chunk carry a hash for each.
        assert!(recorded(&entry(&vec![b'x'; 600_000], key)));
        // An empty body is still an entry (a cached redirect).
        assert!(recorded(&entry(b"", key)));

        assert!(!recorded(b""));
        assert!(!recorded(b"console.log(1)\n"));
        // A final word pointing before the start, or past the longest record.
        assert!(!recorded(&[0xff; 64]));
        assert!(!recorded(&vec![0; 300_000]));
        // A key that is no URL, and one that is not text.
        assert!(!recorded(&entry(b"x", b"no-url-here")));
        assert!(!recorded(&entry(b"x", b"a,:https://example.com/\x01")));
        // A version Firefox never wrote.
        let mut future = entry(b"x", key);
        future[1 + 4 + 2 + 3] = 9;
        assert!(!recorded(&future));
        // A key length that runs past the record.
        let mut long = entry(b"x", key);
        long[1 + 4 + 2 + 24..][..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!recorded(&long));
    }

    #[test]
    fn only_a_file_placed_as_firefox_places_it_is_an_entry() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let entries = dir.path().join("cache2").join("entries");
        std::fs::create_dir_all(&entries).expect("the entries dir");
        let bytes = entry(b"console.log(1)\n", b":https://example.com/app.js");
        let write = |path: &Path| {
            std::fs::write(path, &bytes).expect("the entry");
            is_entry(path)
        };
        assert!(write(
            &entries.join("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567")
        ));
        // The same bytes under another name, or in another directory.
        assert!(!write(&entries.join("app.js")));
        assert!(!write(
            &dir.path().join("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567")
        ));
        // The right place, without the record.
        let plain = entries.join("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        std::fs::write(&plain, b"console.log(1)\n").expect("a plain file");
        assert!(!is_entry(&plain));
        assert!(!is_entry(
            &entries.join("0000000000000000000000000000000000000000")
        ));
    }
}
