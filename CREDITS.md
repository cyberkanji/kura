# Credits

## Upstream

**ModelGrabber** — https://github.com/JakeSwiz/ModelGrabber
by **JakeSwiz** (Swiz Security), MIT licence.

`kura` is a rebranded build of that project. The design and the implementation
are his:

- the resolve → inventory → download → verify → archive pipeline
- pinning a revision to a commit SHA before any file is requested, so a repo that
  moves mid-download still yields a consistent archive
- taking the file inventory from the API instead of trusting the local HF cache
- hashing each file on the same pass that feeds it into the tar, so a model is
  never read twice, and aborting before publish on a publisher-hash mismatch
- the `tar` → `zstd` streaming write with no intermediate `.tar` and no model in
  memory
- the temp-file-then-`persist_noclobber` publish rule
- `manifest.json` schema version 1 and the selection digest
- path validation (absolute, `..`, backslash, control characters, case-fold
  collisions) rather than path sanitising
- the separate network and compression semaphores
- the test suite in `src/download.rs` and `src/archive.rs`

Pinned upstream commit at the time this build was taken:
`2ea3038e3d3791b458407ac7aef03d27c616a12c` (2026-12-12).

If you find this useful, the credit belongs upstream. Star the original:
https://github.com/JakeSwiz/ModelGrabber

## This build

`kura` — https://github.com/cyberkanji/kura
by **kanji** (https://github.com/cyberkanji)

Changes, all cosmetic or packaging:

- crate and binary renamed `modelgrabber` → `kura`, version metadata, authors,
  description, keywords, repository URL
- CLI identity: `name`, `about`, `long_about`, author field
- console banner and gate art in `src/main.rs`
- default archive directory `models` → `vault`
- README, this file, `LICENSE` attribution, `.gitignore`, CI workflow
- attribution header at the top of `src/main.rs`, `src/download.rs`,
  `src/archive.rs`

No behaviour, archive format, flag or output path layout was changed beyond the
default output directory name.
