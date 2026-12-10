# rust-artifact-cleaner

Deterministically discovers Rust build outputs below a root directory and
invokes `cargo clean` once per unique target directory. It never follows
symlinks, traverses Git metadata, or deletes a target belonging to the running
binary. Implicit source modules such as `src/target` are excluded unless that
path is explicitly configured as Cargo's target directory. Overlapping target
paths are collapsed into the outer cleanup so workers never race over the same
tree or double-count reclaimed bytes.

Cleanup uses a bounded parallel worker pool for discovery, measurement,
Git-tracked-file prefetching, Cargo cleanup, and orphan removal. Discovery and
size measurement use macOS `getattrlistbulk` (via a work-stealing thread pool,
defaulting to up to 12 scan threads) and prune known non-Rust cache/system trees
(`~/Library`, `.rustup`, `.shiv`, `.Trash`, `.cache/{uv,go-build,go,python-cli-runner,bazel,gh,pip}`,
and `pkg/mod` unless `ROOT` itself is inside them). Cargo/orphan workers default
to up to 8 concurrent jobs (`--jobs N` / `-j N`). Each worker streams Cargo
stdout and stderr line-by-line to the cleaner's stderr with a task and worker
prefix:

```text
[clean 2/8 worker 2] starting cargo clean ...
[clean 2/8 worker 2] cargo:stderr      Removed 1234 files, 1.2GiB total
[clean 2/8 worker 2] finished with cleaned; reclaimed 1.2 GiB; elapsed 1.42s
```

The final human or JSON report remains on stdout, so live progress stays visible
while report redirection remains safe:

```text
rust-artifact-cleaner ~/dev --clean --jobs 4 --json > report.json
```

The default mode is a read-only plan:

```text
cargo run --release --manifest-path rust-artifact-cleaner/Cargo.toml -- \
  ~/dev --dry-run --measure
```

Build it outside the tree it will clean so its own build output is not a
candidate:

```text
CARGO_TARGET_DIR=/tmp/rust-artifact-cleaner-target \
  cargo build --release --manifest-path rust-artifact-cleaner/Cargo.toml
```

Apply Cargo cleanup explicitly:

```text
/tmp/rust-artifact-cleaner-target/release/rust-artifact-cleaner \
  ~/dev --clean
```

The default scan is Cargo-target-only so repeat runs avoid walking known
non-Rust caches. `--secondary` adds likely generated trees (`build`, `dist`,
`out`, `.gradle`, `.nextest`, virtual environments, and `node_modules`) and
profiling outputs to the report. `--measure` implies `--secondary` and
recursively sums file sizes. Measurement is intentionally opt-in for dry-runs
because a large tree can contain millions of files. `--clean` measures Cargo
targets by default so the report can show reclaimed space.

Under `--clean`, the tool automatically cleans all discovered Cargo targets
(including split `build.build-dir` layouts and custom-named Cargo target
directories identified by Cargo's `CACHEDIR.TAG`, `.rustc_info.json`, or
`.cargo-lock`/`.cargo-artifact-lock`/`.cargo-build-lock` markers), orphan Rust
targets and shared Cargo build directories under `ROOT`, profiling outputs
(`*.profraw`, `*.profdata`, `*.gcda`, `*.gcno`), and secondary log files
(`*.log`, `*.out`, and rotated `*.log.*`/`*.out.*`).

File cleanup never deletes content that is not disposable:

- Git-tracked files are kept. The tool runs `git ls-files` once per repository
  that contains a candidate; if Git cannot list a repository, every candidate
  in it is kept and an error is reported. The JSON field
  `skipped_tracked_files` counts kept files.
- Cargo registry and Git caches (`.cargo/registry`, `.cargo/git`) are pruned
  and never touched, even when `ROOT` is `$HOME`.
- These are never classified as log files: Go module caches (`pkg/mod`),
  `uv` package caches (`.cache/uv`), `$HOME/Library`, `.copilot/session-state`,
  LevelDB/RocksDB directories (`CURRENT` plus `MANIFEST-*`), and Kafka
  partition directories (`leader-epoch-checkpoint`, `partition.metadata`, or
  `*.timeindex`), whose `*.log` files are data.

Write report and stderr captures outside ROOT, or the log cleanup may delete
them.

Other secondary candidates (`build`, `dist`, `out`, `.gradle`, `.nextest`,
`.venv`, `node_modules`) are report-only. Cargo registry and Git caches outside
the selected root are never touched.

Useful options:

```text
--dry-run             Plan only (the default)
--clean               Clean all discovered targets, orphans, profiling, and log files
                      (or prune selected stale buckets when combined with --stale)
--jobs N, -j N        Cargo/orphan workers (default: up to 8); scan threads (default: up to 12)
--measure             Measure all candidate directories during dry-run
--throttle            Lower CPU/disk priority (nice 19, background QoS, throttled I/O)
--no-throttle         Run at normal priority (default)
--all                 Print every secondary candidate instead of a bounded list
--json                Emit a machine-readable report
--help
```

## Stale-artifact mode

`--stale` audits (read-only by default; add `--clean` to prune) stale developer
artifact buckets in parallel while intentionally leaving hot regenerable caches
(`~/.cache/uv`, `~/.gradle/caches`, `Mozilla.sccache`, `~/.shiv`, `go-build`,
`python-cli-runner`, `bazel`, `.cargo/{registry,git}`, Homebrew, pip, trivy,
gh, copilot caches) and SIP-protected macOS directories untouched:

```text
rust-artifact-cleaner ~ --stale                                     # read-only audit of all buckets
rust-artifact-cleaner ~ --stale --only worktrees,rustup --clean     # prune selected buckets
rust-artifact-cleaner ~ --stale --stale-dir /path/to/apps --json    # include extra stale dir
```

```text
--stale               Audit/prune stale buckets
--stale-days N        Age threshold in days (default: 30)
--only LIST           Comma-separated buckets: worktrees,copilot-files,docker,rustup,extra-dirs
--stale-dir PATH      Extra directory whose subdirs older than --stale-days are candidates (repeatable;
                      also read from ARTIFACT_CLEANER_STALE_DIRS)
--skip-pr-check       Skip GitHub PR verification for clean >stale-days worktrees
```

## Disk-usage mode

Any of `--usage`, `--top`, `--depth`, `--min-depth`, `--self`, `--files`,
`--min-size`, `--older-than`, `--apparent`, or `--cross-fs` switches to a
read-only ranking. A parallel walk (default: up to 12 threads; override with
`--jobs`) records per-directory totals once and rolls them up to every ancestor,
so every view costs one scan. On macOS it uses `getattrlistbulk` to read many
entries per syscall. It reports allocated bytes like `du`, counts hardlinked
inodes once, skips symlinks, and stays on ROOT's filesystem unless `--cross-fs`
is given.

Runs at normal interactive priority by default; pass `--throttle` (or
`--background`) to lower CPU/disk priority (nice 19, throttled disk I/O,
background QoS on macOS, inherited by `cargo clean`) for unattended runs.

```text
rust-artifact-cleaner ~ --top 10                       # biggest children of ~
rust-artifact-cleaner ~/dev --depth 2 --top 20         # biggest dirs two levels down
rust-artifact-cleaner ~/dev --self --top 20 --files    # fattest single directories and files
rust-artifact-cleaner ~/dev --older-than 60 --min-size 1G --json   # stale and large
```

```text
--usage               Select usage mode (default: top 10 children of ROOT)
--top N               Rows to print (default: 10); --all prints every match
-d, --depth N         Deepest level ranked (default 1; 0 is ROOT)
--min-depth N         Shallowest level ranked (default 1)
--self                Rank by bytes directly inside each directory at any depth,
                      so a parent does not repeat its children
--files               Also list the N largest files
--min-size SIZE       Minimum size, e.g. 500M or 1.5G
--older-than DAYS     Newest file in the subtree is at least DAYS old
--apparent            File lengths instead of allocated blocks
--cross-fs            Descend into other filesystems
```

The MODIFIED column is the newest file mtime inside the subtree, which makes
stale directories easy to spot. `--json` emits `directories` (`path`, `depth`,
`bytes`, `self_bytes`, `files`, `newest_mtime`) and `files`. Usage options
cannot be combined with `--clean`.
