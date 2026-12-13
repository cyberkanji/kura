// Download logic
//
// Upstream: ModelGrabber by JakeSwiz (Swiz Security), MIT.
//   https://github.com/JakeSwiz/ModelGrabber
// Design and implementation by JakeSwiz. See CREDITS.md.

use crate::{Args, archive};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, TryStreamExt, stream};
use globset::{Glob, GlobSet, GlobSetBuilder};
use hf_hub::{HFClient, repository::files::RepoTreeEntry};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc, time::Instant};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Target {
    pub owner: String,
    pub model: String,
    pub revision: String,
}

impl Target {
    // Accept owner/model or owner/model@revision. No revision means main.
    pub fn parse(input: &str) -> Result<Self> {
        let (id, revision) = input.split_once('@').unwrap_or((input, "main"));
        let (owner, model) = id
            .split_once('/')
            .context("expected owner/model[@revision]")?;
        // These two strings also become directory names, so reject path separators
        // and traversal components before using them on disk.
        for part in [owner, model] {
            ensure!(
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "invalid repository ID: {id}"
            );
        }
        ensure!(
            !revision.is_empty()
                && !revision.contains('@')
                && !revision.chars().any(char::is_control),
            "invalid revision"
        );
        Ok(Self {
            owner: owner.into(),
            model: model.into(),
            revision: revision.into(),
        })
    }

    pub fn label(&self) -> String {
        format!("{}/{}@{}", self.owner, self.model, self.revision)
    }
}

pub(crate) struct Filters {
    include: GlobSet,
    exclude: GlobSet,
}

impl Filters {
    pub fn new(include: &[String], exclude: &[String]) -> Result<Self> {
        // Compile the glob patterns once instead of parsing them for every file.
        fn build(patterns: &[String]) -> Result<GlobSet> {
            let mut builder = GlobSetBuilder::new();
            for pattern in patterns {
                builder.add(Glob::new(pattern)?);
            }
            Ok(builder.build()?)
        }
        Ok(Self {
            include: build(include)?,
            exclude: build(exclude)?,
        })
    }

    // No include filters means include everything. Excludes always win.
    fn matches(&self, path: &str) -> bool {
        (self.include.is_empty() || self.include.is_match(path)) && !self.exclude.is_match(path)
    }
}

// Metadata from the Hugging Face tree API, not the contents of the file.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Entry {
    pub path: String,
    pub size: u64,
    pub publisher_sha256: Option<String>,
    pub git_oid: String,
}

// Pair the metadata with the local cache path after a download completes.
#[derive(Debug)]
pub(crate) struct Downloaded {
    pub entry: Entry,
    pub local: PathBuf,
}

// Only accept relative paths with normal components. This keeps repository
// filenames from introducing absolute paths or ../ entries into the archive.
pub(crate) fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
}

pub(crate) fn selection_id(entries: &[Entry]) -> Result<String> {
    // Hash the sorted inventory so different file selections get different archive names.
    // This is not a hash of the model weights or the compressed archive.
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(entries)?)
    ))
}

pub(crate) async fn run(
    client: HFClient,
    target: Target,
    args: Arc<Args>,
    filters: Arc<Filters>,
    network: Arc<Semaphore>,
    compression: Arc<Semaphore>,
) -> Result<()> {
    let start = Instant::now();
    let label = target.label();
    let repo = client.model(target.owner.as_str(), target.model.as_str());

    // Resolve main (or a tag) to a commit hash first. If main changes during
    // a download, every request below still refers to the same revision.
    let commit = repo
        .info()
        .revision(target.revision.as_str())
        .send()
        .await?
        .sha
        .context("publisher did not return a commit SHA")?;
    ensure!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "unexpected commit SHA: {commit}"
    );
    eprintln!("[RESOLVE] {label} -> {commit}");

    // Get the file inventory from HF rather than trusting whatever happens to
    // be in the local cache. The SDK handles pagination.
    let tree = repo
        .list_tree()
        .revision(commit.as_str())
        .recursive(true)
        .expand(true)
        .send()?;
    // Pin the stream in place so we can poll it with next().await.
    futures::pin_mut!(tree);
    let mut entries = Vec::new();
    while let Some(item) = tree.next().await {
        if let RepoTreeEntry::File {
            oid,
            size,
            path,
            lfs,
            ..
        } = item?
        {
            if !filters.matches(&path) {
                continue;
            }
            ensure!(safe_path(&path), "unsafe repository path: {path:?}");
            // Only use an actual publisher LFS SHA-256. A Git OID or Xet hash
            let publisher_sha256 = lfs.and_then(|metadata| metadata.sha256);
            if let Some(hash) = &publisher_sha256 {
                ensure!(
                    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid publisher SHA-256 for {path}"
                );
            }
            entries.push(Entry {
                path,
                size,
                publisher_sha256,
                git_oid: oid,
            });
        }
    }
    ensure!(!entries.is_empty(), "no files matched the filters");
    // Stable file ordering gives the same selection ID for the same inventory.
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    ensure!(
        entries.windows(2).all(|pair| pair[0].path != pair[1].path),
        "duplicate repository paths"
    );
    let mut folded = std::collections::HashSet::new();
    ensure!(
        entries
            .iter()
            .all(|entry| folded.insert(entry.path.to_lowercase())),
        "case-insensitive path collision"
    );
    // Use u64 for byte counts since these models can easily exceed 4 GB.
    // checked_add fails on overflow instead of wrapping the total.
    let total = entries
        .iter()
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
        .context("inventory size overflow")?;
    let selection = selection_id(&entries)?;
    // Keep each commit and file selection separate so new downloads do not overwrite old ones.
    let directory = args
        .output
        .join(&target.owner)
        .join(&target.model)
        .join(&commit);
    let output = directory.join(format!("{selection}-z{}.tar.zst", args.level));
    eprintln!(
        "[PLAN] {label}: {} files, {}",
        entries.len(),
        format_size(total)
    );

    // Metadata only
    if args.plan {
        for entry in &entries {
            println!("{label}\t{}\t{}", entry.size, entry.path);
        }
        println!("[OUTPUT] {}", output.display());
        return Ok(());
    }
    // An existing filename is not proof of integrity. Only skip if explicitly requested.
    if output.try_exists()? {
        ensure!(
            args.skip_existing,
            "archive exists: {} (use --skip-existing to skip without verification)",
            output.display()
        );
        eprintln!("[SKIP] {} (not re-verified)", output.display());
        return Ok(());
    }

    // Queue file futures, not a separate OS thread for every file.
    let mut downloaded: Vec<Downloaded> = stream::iter(entries)
        .map(|entry| {
            let repo = &repo;
            let commit = &commit;
            let network = &network;
            let label = &label;
            async move {
                // If every slot is occupied, await a permit. Tokio can poll other
                // tasks in the meantime. The permit is returned when it goes out of scope.
                let _permit = network.acquire().await?;
                let start = Instant::now();
                // Download the pinned file or reuse it from the HF cache.
                let local = repo
                    .download_file()
                    .filename(entry.path.as_str())
                    .revision(commit.as_str())
                    .send()
                    .await
                    .with_context(|| format!("downloading {}", entry.path))?;
                eprintln!(
                    "[FILE] {label}: {} ({:.2} MiB, {:.2}s)",
                    entry.path,
                    entry.size as f64 / 1048576.0,
                    start.elapsed().as_secs_f64()
                );
                Ok::<_, anyhow::Error>(Downloaded { entry, local })
            }
        })
        .buffer_unordered(args.download_workers.get())
        .try_collect()
        .await?;
    // Downloads finish out of order. Sort again before writing the TAR.
    downloaded.sort_by(|a, b| a.entry.path.cmp(&b.entry.path));

    // This model has all its files now. Wait for a compression slot without blocking Tokio.
    let permit = compression.acquire_owned().await?;
    let level = args.level;
    let threads = args.compression_threads;
    // TAR and zstd use blocking I/O and CPU time. Run them on Tokio's blocking
    // pool rather than tying up the workers polling network futures.
    let report = tokio::task::spawn_blocking(move || {
        // Keep the permit inside the blocking closure until compression actually ends.
        let _permit = permit;
        archive::compress(
            &target, &commit, &selection, downloaded, &output, level, threads,
        )
    })
    .await
    .context("compression worker panicked or was cancelled")??;

    // Calculate how much space was saved after compression.
    eprintln!(
        "[DONE] {label}: {} -> {}, {:.1}% saved, {:.1}s total\n       {}",
        format_size(report.input_bytes),
        format_size(report.output_bytes),
        100.0 * (1.0 - report.output_bytes as f64 / report.input_bytes.max(1) as f64),
        start.elapsed().as_secs_f64(),
        report.path.display()
    );
    Ok(())
}

// Obtain file size and scale it to the appropriate unit.
fn format_size(bytes: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;

    while size >= 1024.0 && unit < units.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }

    format!("{:.2} {}", size, units[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    // Check model ID parsing and reject paths that should never reach the archive.
    #[test]
    fn target_and_paths() {
        assert_eq!(
            Target::parse("org/model@refs/pr/1").unwrap().revision,
            "refs/pr/1"
        );
        assert!(Target::parse("org/../model").is_err());
        assert!(Target::parse("org/model@").is_err());
        for path in ["../x", "/x", "a/../b", "a//b", "a\\b", "a/./b"] {
            assert!(!safe_path(path));
        }
        assert!(safe_path("weights/model-00001.safetensors"));
    }
    // Check that excludes win and different inventories produce different IDs.
    #[test]
    fn filters_and_selection() {
        let filters = Filters::new(&["*.safetensors".into()], &["old*".into()]).unwrap();
        assert!(filters.matches("model-00001.safetensors"));
        assert!(!filters.matches("old.safetensors"));
        assert!(!filters.matches("config.json"));
        let entry = Entry {
            path: "a".into(),
            size: 1,
            publisher_sha256: None,
            git_oid: "x".into(),
        };
        let mut other = entry.clone();
        other.path = "b".into();
        assert_ne!(
            selection_id(&[entry]).unwrap(),
            selection_id(&[other]).unwrap()
        );
    }
}
