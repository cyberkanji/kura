// kura -- cold storage for Hugging Face models.
//
// Upstream: ModelGrabber by JakeSwiz (Swiz Security), MIT.
//   https://github.com/JakeSwiz/ModelGrabber
// This build keeps the download, verification and archiving design intact; the
// identity, the interface text and the console art are kanji's. See CREDITS.md.

// main -> CLI and job scheduling.
mod archive;
mod download;

use anyhow::{Result, bail};
use clap::Parser;
use futures::{StreamExt, stream};
use hf_hub::HFClient;
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc};
use tokio::sync::Semaphore;

fn print_banner() {
    println!(
        r##"
      ..
< .z@8"`
 !@88E           x.    .        .u    .
 '888E   u     .@88k  z88u    .d88B :@8c        u
  888E u@8NL  ~"8888 ^8888   ="8888f8888r    us888u.
  888E`"88*"    8888  888R     4888>'88"  .@88 "8888"
  888E .dN.     8888  888R     4888> '    9888  9888
  888E~8888     8888  888R     4888>      9888  9888
  888E '888&    8888 ,888B .  .d888L .+   9888  9888
  888E  9888.  "8888Y 8888"   ^"8888*"    9888  9888
'"888*" 4888"   `Y"   'YP        "Y"      "888*""888"
   ""    ""                                ^Y"   ^Y'

    kanji // cold storage // pin the commit, verify the hash, keep the bytes
"##
    );
}

fn print_gate() {
    println!(
        r##"
        ______________________________________
       /                                      \
      /________________________________________\
    __|__________________________________________|__
   |________________________________________________|
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
             ||                        ||
        _____||________________________||_____
       |_____||________________________||_____|

       "tHe WaReHoUsE iS aLwAyS oPeN"
    "##
    );
}

#[derive(Debug, Parser)]
#[command(
    name = "kura",
    version,
    author = "kanji",
    about = "Pull a model off Hugging Face and put it somewhere it cannot be taken back.",
    long_about = "Resolve a Hugging Face repository to a commit, verify every file against the publisher's SHA-256, \
and write the result as a single zstd-compressed tar with a manifest. Pin the revision, archive the inventory, \
keep the bytes. Storage is cheaper than regret."
)]
pub(crate) struct Args {
    /// Model IDs in owner/model[@revision] format. Defaults to main.
    #[arg(required = true, value_name = "MODEL")]
    models: Vec<String>,
    /// Output archive directory.
    #[arg(long, default_value = "vault")]
    output: PathBuf,
    /// Max active model jobs, including compression.
    #[arg(long, default_value = "2")]
    jobs: NonZeroUsize,
    /// Max concurrent file downloads across all models.
    #[arg(long, default_value = "8")]
    download_workers: NonZeroUsize,
    /// Max archives being compressed at once.
    #[arg(long, default_value = "1")]
    compression_jobs: NonZeroUsize,
    /// Zstd worker threads per archive (0 = single-threaded).
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(0..=64))]
    compression_threads: u32,
    /// Zstandard compression level.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(i32).range(1..=19))]
    level: i32,
    /// Include matching paths. Repeat this flag to add patterns.
    #[arg(long, value_name = "GLOB")]
    include: Vec<String>,
    /// Exclude matching paths, even if an include pattern matches.
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// List the selected files and output path without downloading them.
    #[arg(long)]
    plan: bool,
    /// Skip existing archives without checking their contents.
    #[arg(long)]
    skip_existing: bool,
}

// macro to create the Tokio runtime and runs the async main function on it.
#[tokio::main]
async fn main() -> Result<()> {
    // cool ahh banner
    print_banner();

    print_gate();

    // Arc lets the jobs share these values instead of copying the underlying data.
    let args = Arc::new(Args::parse());
    let client = HFClient::new()?;
    // Separate limits for network I/O and compression. One model can download
    // while another uses the CPU to compress its files.
    let network = Arc::new(Semaphore::new(args.download_workers.get()));
    let compression = Arc::new(Semaphore::new(args.compression_jobs.get()));

    // Check model ID and filter up front so bad input fails before a download starts.
    let mut targets = args
        .models
        .iter()
        .map(|id| download::Target::parse(id))
        .collect::<Result<Vec<_>>>()?;
    // No reason to process the exact same model/revision twice in one run.
    targets.sort();
    targets.dedup();
    let filters = Arc::new(download::Filters::new(&args.include, &args.exclude)?);

    let mut tasks = stream::iter(targets)
        .map(|target| {
            // Clone the SDK client handle and the Arc pointers for this job.
            let client = client.clone();
            let args = Arc::clone(&args);
            let network = Arc::clone(&network);
            let compression = Arc::clone(&compression);
            let filters = Arc::clone(&filters);
            // Move these handles into the future so it owns them across await points.
            async move {
                let label = target.label();
                let result =
                    download::run(client, target, args, filters, network, compression).await;
                (label, result)
            }
        })
        .buffer_unordered(args.jobs.get());

    // A failed model should not kill the other jobs. Finish the queue and
    // return a nonzero exit status if anything failed.
    let mut failures = 0;
    while let Some((label, result)) = tasks.next().await {
        if let Err(error) = result {
            eprintln!("[ERROR] {label}: {error:#}");
            failures += 1;
        }
    }
    if failures != 0 {
        bail!("{failures} model job(s) failed");
    }
    Ok(())
}
