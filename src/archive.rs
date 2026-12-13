// Archive Logic
//
// Upstream: ModelGrabber by JakeSwiz (Swiz Security), MIT.
//   https://github.com/JakeSwiz/ModelGrabber
// Design and implementation by JakeSwiz. See CREDITS.md.

use crate::download::{Downloaded, Entry, Target, safe_path};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

// Record the local digest separately from the publisher verification result.
#[derive(Serialize)]
struct FileRecord {
    // Put Entry fields directly into this JSON object instead of nesting them.
    #[serde(flatten)]
    entry: Entry,
    sha256: String,
    publisher_sha256_verified: bool,
}

// Metadata needed to identify and check the original files after extraction.
#[derive(Serialize)]
struct Manifest<'a> {
    schema_version: u32,
    repository: String,
    requested_revision: &'a str,
    commit: &'a str,
    selection_sha256: &'a str,
    compression_level: i32,
    files: Vec<FileRecord>,
}

pub(crate) struct Report {
    pub path: PathBuf,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

// Wrap any Read implementation so TAR can hash bytes as it reads them
// This saves a second pass over potentially hundreds of GB of weights ;)
struct HashReader<R> {
    inner: R,
    hash: Sha256,
    bytes: u64,
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Read into the caller's buffer and hash only the bytes actually returned.
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

// Normalize TAR metadata instead of leaking the cache file's owner, timestamps
// or permissions. TAR still needs the original size before writing the file.
fn header(size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(size);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    header
}

pub(crate) fn compress(
    target: &Target,
    commit: &str,
    selection: &str,
    downloaded: Vec<Downloaded>,
    output: &Path,
    level: i32,
    threads: u32,
) -> Result<Report> {
    let directory = output.parent().context("missing archive parent")?;
    fs::create_dir_all(directory)?;
    // Write to a temporary file in the destination directory. If something fails,
    // dropping it normally cleans up the partial archive.
    let mut temp = NamedTempFile::new_in(directory)?;
    // TAR writes straight into zstd, which writes straight to disk. No intermediate
    // .tar file and no need to load an entire model into memory.
    let mut encoder = zstd::stream::write::Encoder::new(temp.as_file_mut(), level)?;
    // These are native zstd workers, separate from the Tokio runtime.
    if threads != 0 {
        encoder.multithread(threads)?;
    }
    // Add a frame checksum for corruption detection during decompression.
    encoder.include_checksum(true)?;
    let mut tar = tar::Builder::new(encoder);
    let mut records = Vec::with_capacity(downloaded.len());
    let mut input_bytes = 0u64;

    eprintln!(
        "[COMPRESS] {}: level {level}, {threads} zstd workers",
        target.label()
    );
    for Downloaded { entry, local } in downloaded {
        ensure!(
            safe_path(&entry.path),
            "unsafe archive path: {:?}",
            entry.path
        );
        let file = File::open(&local).with_context(|| format!("opening {}", local.display()))?;
        // Catch a wrong-sized cache file before sending any of its data to TAR.
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() == entry.size,
            "file type/size mismatch for {}: expected {}, got {}",
            entry.path,
            entry.size,
            metadata.len()
        );
        // take() caps the reader at the advertised file size so extra bytes
        // cannot spill into the next TAR entry. HashReader tracks what was read.
        let mut reader = HashReader {
            inner: file.take(entry.size),
            hash: Sha256::new(),
            bytes: 0,
        };
        // HF cache files can be symlinks to blobs. Archive the actual bytes as a
        // regular file so the result does not depend on the original cache layout.
        tar.append_data(
            &mut header(entry.size),
            Path::new("model").join(&entry.path),
            &mut reader,
        )?;
        ensure!(reader.bytes == entry.size, "short read: {}", entry.path);
        // Check for extra bytes after the size-limited read.
        let mut file = reader.inner.into_inner();
        let mut extra = [0u8; 1];
        ensure!(
            file.read(&mut extra)? == 0,
            "file grew while archiving: {}",
            entry.path
        );
        // finalize() returns the digest of the bytes sent to TAR. Compare it
        // against the publisher hash if one was supplied. A local hash alone
        // does not authenticate a file.
        let hash = format!("{:x}", reader.hash.finalize());
        if let Some(expected) = &entry.publisher_sha256 {
            ensure!(
                hash.eq_ignore_ascii_case(expected),
                "SHA-256 mismatch for {}: expected {}, got {}",
                entry.path,
                expected,
                hash
            );
        }
        input_bytes = input_bytes
            .checked_add(reader.bytes)
            .context("byte count overflow")?;
        eprintln!(
            "[PACK] {}: {} bytes, sha256 {}{}",
            entry.path,
            reader.bytes,
            hash,
            if entry.publisher_sha256.is_some() {
                " (publisher match)"
            } else {
                " (local digest only)"
            }
        );
        records.push(FileRecord {
            publisher_sha256_verified: entry.publisher_sha256.is_some(),
            entry,
            sha256: hash,
        });
    }

    // Write the manifest last because the final digests are only available now.
    let manifest = Manifest {
        schema_version: 1,
        repository: format!("{}/{}", target.owner, target.model),
        requested_revision: &target.revision,
        commit,
        selection_sha256: selection,
        compression_level: level,
        files: records,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    tar.append_data(
        &mut header(bytes.len() as u64),
        "manifest.json",
        bytes.as_slice(),
    )?;
    // Finish the TAR stream first, then flush and finish the zstd frame.
    tar.into_inner()?.finish()?;
    // Flush the archive to storage before publishing the final filename.
    temp.as_file().sync_all()?;
    let output_bytes = temp.as_file().metadata()?.len();
    // Do not overwrite an existing archive, even if another process creates it
    // after our earlier existence check.
    temp.persist_noclobber(output)
        .with_context(|| format!("publishing {}", output.display()))?;
    // Sync the directory entry too on Unix so the new filename is durable.
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(Report {
        path: output.to_path_buf(),
        input_bytes,
        output_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    // Generate test bytes locally. No network or real model needed for these tests.
    fn fixture(dir: &Path, wrong_hash: bool) -> Downloaded {
        let local = dir.join("fixture");
        let data = b"test model data\n".repeat(1000);
        fs::write(&local, &data).unwrap();
        let hash = if wrong_hash {
            "0".repeat(64)
        } else {
            format!("{:x}", Sha256::digest(&data))
        };
        Downloaded {
            local,
            entry: Entry {
                path: "weights/test.safetensors".into(),
                size: data.len() as u64,
                publisher_sha256: Some(hash),
                git_oid: "test".into(),
            },
        }
    }
    // Extract the archive in memory, compare the original bytes and check the manifest.
    // A second write to the same path must fail without changing the first archive.
    #[test]
    fn archive_roundtrip_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("test.tar.zst");
        let target = Target::parse("org/model").unwrap();
        let item = fixture(dir.path(), false);
        let expected = fs::read(&item.local).unwrap();
        let report = compress(&target, "commit", "selection", vec![item], &output, 3, 2).unwrap();
        assert_eq!(report.input_bytes, expected.len() as u64);
        let decoder = zstd::stream::read::Decoder::new(File::open(&output).unwrap()).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let mut entries = archive.entries().unwrap();
        let mut first = entries.next().unwrap().unwrap();
        assert_eq!(
            first.path().unwrap().as_ref(),
            Path::new("model/weights/test.safetensors")
        );
        let mut actual = Vec::new();
        first.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, expected);
        let mut manifest = entries.next().unwrap().unwrap();
        assert_eq!(
            manifest.path().unwrap().as_ref(),
            Path::new("manifest.json")
        );
        let json: serde_json::Value = serde_json::from_reader(&mut manifest).unwrap();
        assert_eq!(
            json["files"][0]["publisher_sha256_verified"].as_bool(),
            Some(true)
        );
        assert!(entries.next().is_none());
        let before = fs::read(&output).unwrap();
        assert!(
            compress(
                &target,
                "commit",
                "selection",
                vec![fixture(dir.path(), false)],
                &output,
                3,
                0
            )
            .is_err()
        );
        assert_eq!(fs::read(&output).unwrap(), before);
    }
    // A bad publisher hash should fail before a final archive is published.
    #[test]
    fn hash_mismatch_does_not_publish() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("test.tar.zst");
        let target = Target::parse("org/model").unwrap();
        assert!(
            compress(
                &target,
                "commit",
                "selection",
                vec![fixture(dir.path(), true)],
                &output,
                3,
                0
            )
            .is_err()
        );
        assert!(!output.exists());
    }
}
