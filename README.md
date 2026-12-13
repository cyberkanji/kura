# kura — 蔵

```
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

   cold storage for models // pin the commit, verify the hash, keep the bytes
```

`kura` (蔵) is a storehouse. This one holds Hugging Face repositories: it resolves
a name to a commit, lists the inventory, downloads the files, checks every byte
against the publisher's SHA-256, and writes the whole thing as a single
zstd-compressed tar with a manifest. Nothing is left half-archived — a failure
leaves no file behind, and a published archive is never overwritten.

Built for the case where a repo disappears, gets gated, gets re-licensed, or the
weights get swapped under the same name. Pin the revision and you keep the bytes
you actually tested against.

> **Upstream:** this is a rebranded build of [ModelGrabber](https://github.com/JakeSwiz/ModelGrabber)
> by **JakeSwiz / Swiz Security** — the download pipeline, the verification
> design and the archive format are his. Full attribution in [CREDITS.md](CREDITS.md).

## Why it exists

Regulation is not the threat. Quiet removal is. A model you can name but cannot
re-download is a dead dependency, and a model that silently changed under `main`
is worse — it makes every result you published unverifiable.

So: resolve once, hash everything, store it in a container that carries its own
manifest. `kura` writes the commit, the requested revision, the selection digest
and a per-file SHA-256 into the archive, so extraction tells you exactly what you
have rather than what you hoped you had.

## Install

Rust 1.85+ (edition 2024).

```bash
git clone https://github.com/cyberkanji/kura.git
cd kura
cargo install --path .
```

If Rust isn't installed:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Windows: install from [rustup.rs](https://rustup.rs/), then run the same
`cargo install --path .`.

## Use

```bash
kura owner/model
```

Everything lands under `./vault/<owner>/<model>/<commit>/<selection>-z<level>.tar.zst`.

```bash
# see what would be pulled, download nothing
kura owner/model --plan

# two models at once, four download workers each
kura owner/a owner/b --jobs 2 --download-workers 4

# only the weights, skip the rest of the repo
kura owner/model --include '*.safetensors' --include '*.json'

# drop the optimizer states
kura owner/model --exclude '*optim*'

# archive somewhere else, compress harder
kura owner/model --output /mnt/cold --level 12

# re-run a queue without re-verifying finished archives
kura owner/m1 owner/m2 --skip-existing
```

Smoke test with something small:

```bash
kura peft-internal-testing/tiny-random-gpt2
```

Full flag list:

```bash
kura --help
```

| flag | default | what it does |
| --- | --- | --- |
| `--output` | `vault` | archive root |
| `--jobs` | `2` | models processed at once, compression included |
| `--download-workers` | `8` | concurrent file downloads across all models |
| `--compression-jobs` | `1` | archives compressed at once |
| `--compression-threads` | `8` | zstd workers per archive (`0` = single-threaded) |
| `--level` | `3` | zstd level, 1–19 |
| `--include` / `--exclude` | — | glob filters, repeatable, excludes win |
| `--plan` | off | list the inventory and output path, download nothing |
| `--skip-existing` | off | skip a finished archive without re-checking it |

## What is inside an archive

```
model/<repo path>        original file bytes, regular files, mode 0644, mtime 0
manifest.json            schema, repo, revision, commit, selection digest, per-file SHA-256
```

The tar is streamed straight into zstd and straight to disk — no intermediate
`.tar`, no model held in memory. Read the manifest without extracting:

```bash
zstd -dc kura-vault.tar.zst | tar -xO manifest.json
```

Extract everything:

```bash
zstd -dc archive.tar.zst | tar -xf -
```

`brew install zstd` on macOS if it isn't already there.

## Design

- **The commit is pinned first.** `main` is resolved to a SHA before a single
  file is requested, so a repo that moves mid-download still produces a
  consistent archive.
- **The inventory comes from the API, not the cache.** Whatever happens to be
  sitting in the local HF cache is not evidence of what the repo contains.
- **Publisher hashes win.** Every file is hashed while it is read into the tar,
  in the same pass — a model is not read twice. A mismatch aborts before the
  archive is published.
- **Filenames are validated, not sanitised.** Repository paths that are absolute,
  traverse upward, contain backslashes, control characters or case-insensitive
  collisions are rejected rather than rewritten.
- **Network I/O and compression have separate limits.** One model can download
  while another burns CPU, which is most of the wall-clock saving on a queue.
- **A failure is contained.** One bad model does not kill the queue; the run
  exits non-zero at the end.

## Credit

`kura` is `ModelGrabber` with a different coat of paint. The architecture, the
verification model, the tar/zstd pipeline, the manifest schema and the tests come
from **JakeSwiz** ([github.com/JakeSwiz](https://github.com/JakeSwiz)) under the
MIT licence. Go and star the original:
[**JakeSwiz/ModelGrabber**](https://github.com/JakeSwiz/ModelGrabber).

What changed here: package and binary name, CLI identity and help text, console
art, default archive directory (`vault` instead of `models`), README, licence
attribution, CI. No behaviour was altered.

## Licence

MIT. See [LICENSE](LICENSE) — the original copyright notice is retained.

---

`cyberkanji.pages.dev` · no wrappers, no firmware
