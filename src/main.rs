use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};
#[cfg(test)]
use std::time::UNIX_EPOCH;

mod compact;
mod listing;
mod stale;
mod throttle;
mod usage;

use compact::CompactOptions;
use listing::{Kind, Lister};
use stale::{Bucket, StaleOptions};
use usage::UsageOptions;

const MAX_DEFAULT_JOBS: usize = 8;
const MAX_DEFAULT_SCAN_THREADS: usize = 12;

const SECONDARY_DIRECTORY_KINDS: &[(&str, &str)] = &[
    ("build", "build-tree"),
    ("dist", "distribution-tree"),
    ("out", "output-tree"),
    (".gradle", "gradle-cache"),
    (".nextest", "nextest-state"),
    (".venv", "python-virtualenv"),
    (".tox", "python-tox"),
    ("node_modules", "node-dependencies"),
    ("logs", "log-tree"),
];

const PRUNED_DIRECTORY_NAMES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".gradle",
    ".nextest",
    ".venv",
    "venv",
    ".tox",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".mypy_cache_retry",
    ".ruff_cache",
    "site-packages",
    "extracted-include-protos",
    ".bazel-root",
    "bazel-out",
    "bazel-bin",
    ".terraform",
];

const RUST_SOURCE_DIRECTORY_NAMES: &[&str] = &["src", "tests", "benches", "examples"];

// `*.log`/`*.out` inside these trees are data or evidence, not disposable logs:
// Go module caches and uv package caches are content-verified package stores,
// and agent session state holds artifacts that other live sessions still reference.
const PROTECTED_LOG_COMPONENT_SEQUENCES: &[&[&str]] = &[
    &["pkg", "mod"],
    &[".copilot", "session-state"],
    &[".cache", "uv"],
];

#[cfg(test)]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    DryRun,
    Clean,
}

#[derive(Debug)]
struct Options {
    root: PathBuf,
    mode: Mode,
    jobs: usize,
    jobs_explicit: bool,
    throttle: bool,
    usage: Option<UsageOptions>,
    stale: Option<StaleOptions>,
    compact: Option<CompactOptions>,
    keep_recent: Option<Duration>,
    measure: bool,
    secondary: bool,
    clean_orphans: bool,
    clean_profiling: bool,
    clean_logs: bool,
    print_all: bool,
    json: bool,
}

/// Non-Rust cache and system trees that never contain Cargo workspaces or
/// disposable logs and can safely be pruned during home-scale discovery.
#[derive(Debug, Default)]
struct PrunePolicy {
    pruned_roots: Vec<PathBuf>,
    prune_pkg_mod: bool,
    prune_cache_uv: bool,
}

impl PrunePolicy {
    fn for_scan(root: &Path, home: Option<&Path>, log_policy: &LogPolicy) -> Self {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for protected in &log_policy.protected_roots {
            candidates.push(protected.clone());
        }
        if let Some(home) = home {
            for rel in [
                "Library",
                ".rustup",
                ".shiv",
                ".Trash",
                ".cache/uv",
                ".cache/go-build",
                ".cache/go",
                ".cache/python-cli-runner",
                ".cache/bazel",
                ".cache/gh",
                ".cache/pip",
            ] {
                let path = home.join(rel);
                if let Ok(canonical) = fs::canonicalize(&path) {
                    if canonical != path {
                        candidates.push(canonical);
                    }
                }
                candidates.push(path);
            }
        }
        // Never prune a path if the user explicitly pointed `root` inside it.
        let mut pruned_roots = Vec::new();
        for candidate in candidates {
            if !root.starts_with(&candidate) && !pruned_roots.contains(&candidate) {
                pruned_roots.push(candidate);
            }
        }
        let root_components: Vec<&OsStr> = root.components().map(|c| c.as_os_str()).collect();
        let in_sequence = |seq: &[&str]| {
            root_components.windows(seq.len()).any(|w| {
                w.iter()
                    .zip(seq.iter())
                    .all(|(c, expected)| *c == OsStr::new(expected))
            })
        };
        Self {
            pruned_roots,
            prune_pkg_mod: !in_sequence(&["pkg", "mod"]),
            prune_cache_uv: !in_sequence(&[".cache", "uv"]),
        }
    }

    fn prunes(&self, path: &Path) -> bool {
        if self.pruned_roots.iter().any(|root| path == root) {
            return true;
        }
        // Python virtualenv trees inside `build/<pkg>/environments`.
        if path.file_name() == Some(OsStr::new("environments"))
            && path
                .ancestors()
                .skip(1)
                .take(2)
                .any(|ancestor| ancestor.file_name() == Some(OsStr::new("build")))
        {
            return true;
        }
        if self.prune_pkg_mod
            && path.file_name() == Some(OsStr::new("mod"))
            && path.parent().and_then(Path::file_name) == Some(OsStr::new("pkg"))
        {
            return true;
        }
        if self.prune_cache_uv
            && path.file_name() == Some(OsStr::new("uv"))
            && path.parent().and_then(Path::file_name) == Some(OsStr::new(".cache"))
        {
            return true;
        }
        false
    }
}

/// Locations whose `*.log`/`*.out` files are never classified as disposable logs.
#[derive(Debug, Default)]
struct LogPolicy {
    protected_roots: Vec<PathBuf>,
}

impl LogPolicy {
    fn from_home(home: Option<&Path>) -> Self {
        let mut protected_roots = Vec::new();
        if let Some(home) = home {
            // macOS application data under ~/Library includes LevelDB stores and live app logs.
            let library = home.join("Library");
            if let Ok(canonical) = fs::canonicalize(&library) {
                if canonical != library {
                    protected_roots.push(canonical);
                }
            }
            protected_roots.push(library);
        }
        Self { protected_roots }
    }

    fn protects(&self, path: &Path) -> bool {
        if self
            .protected_roots
            .iter()
            .any(|root| path.starts_with(root))
        {
            return true;
        }
        let components = path
            .components()
            .map(|component| component.as_os_str())
            .collect::<Vec<_>>();
        PROTECTED_LOG_COMPONENT_SEQUENCES.iter().any(|sequence| {
            components.windows(sequence.len()).any(|window| {
                window
                    .iter()
                    .zip(sequence.iter())
                    .all(|(component, expected)| *component == OsStr::new(expected))
            })
        })
    }
}

/// Caches `git ls-files` per repository so file cleanup never deletes tracked content.
#[derive(Debug, Default)]
struct TrackedFiles {
    repository_for_directory: BTreeMap<PathBuf, Option<PathBuf>>,
    tracked_by_repository: BTreeMap<PathBuf, Option<BTreeSet<PathBuf>>>,
}

impl TrackedFiles {
    /// Returns true when `path` is tracked by Git or tracking cannot be determined.
    fn protects(&mut self, path: &Path, errors: &mut Vec<String>) -> bool {
        let Some(directory) = path.parent() else {
            return false;
        };
        let Some(repository) = self.repository_for(directory) else {
            return false;
        };
        if !self.tracked_by_repository.contains_key(&repository) {
            let tracked = match list_tracked_files(&repository) {
                Ok(tracked) => Some(tracked),
                Err(error) => {
                    errors.push(format!(
                        "cannot list Git-tracked files in {}: {error}; skipping file cleanup there",
                        repository.display()
                    ));
                    None
                }
            };
            self.tracked_by_repository
                .insert(repository.clone(), tracked);
        }
        match &self.tracked_by_repository[&repository] {
            Some(tracked) => tracked.contains(path),
            None => true,
        }
    }

    /// Pre-populates `git ls-files -z` in parallel across all unique Git
    /// repositories containing candidate files so cleanup does not stall serially.
    fn prefetch<'a, I>(&mut self, paths: I, threads: usize, errors: &mut Vec<String>)
    where
        I: IntoIterator<Item = &'a Path>,
    {
        let mut repos = BTreeSet::new();
        for path in paths {
            if let Some(parent) = path.parent() {
                if let Some(repo) = self.repository_for(parent) {
                    if !self.tracked_by_repository.contains_key(&repo) {
                        repos.insert(repo);
                    }
                }
            }
        }
        if repos.is_empty() {
            return;
        }
        let repo_list: Vec<PathBuf> = repos.into_iter().collect();
        let worker_count = threads.max(1).min(repo_list.len());
        let next = AtomicUsize::new(0);
        type TrackedResult = (PathBuf, Result<BTreeSet<PathBuf>, String>);
        let results: Mutex<Vec<TrackedResult>> = Mutex::new(Vec::with_capacity(repo_list.len()));

        thread::scope(|scope| {
            for _ in 0..worker_count {
                let next = &next;
                let repo_list = &repo_list;
                let results = &results;
                scope.spawn(move || {
                    throttle::background_current_thread();
                    let mut local = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(repo) = repo_list.get(idx) else {
                            break;
                        };
                        local.push((repo.clone(), list_tracked_files(repo)));
                    }
                    results.lock().expect("git prefetch lock poisoned").extend(local);
                });
            }
        });

        let mut fetched = results.into_inner().expect("git prefetch lock poisoned");
        fetched.sort_by(|a, b| a.0.cmp(&b.0));
        for (repo, result) in fetched {
            let tracked = match result {
                Ok(tracked) => Some(tracked),
                Err(error) => {
                    errors.push(format!(
                        "cannot list Git-tracked files in {}: {error}; skipping file cleanup there",
                        repo.display()
                    ));
                    None
                }
            };
            self.tracked_by_repository.insert(repo, tracked);
        }
    }

    fn repository_for(&mut self, directory: &Path) -> Option<PathBuf> {
        if let Some(repository) = self.repository_for_directory.get(directory) {
            return repository.clone();
        }
        let repository = directory
            .ancestors()
            .find(|ancestor| fs::symlink_metadata(ancestor.join(".git")).is_ok())
            .map(Path::to_path_buf);
        self.repository_for_directory
            .insert(directory.to_path_buf(), repository.clone());
        repository
    }
}

fn list_tracked_files(repository: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["ls-files", "-z"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|relative| !relative.is_empty())
        .map(|relative| repository.join(bytes_to_path(relative)))
        .collect())
}

#[cfg(unix)]
fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

#[derive(Debug, Default)]
struct Discovery {
    manifests: Vec<PathBuf>,
    targets: Vec<RawTarget>,
    secondary_directories: Vec<SecondaryDirectory>,
    secondary_files: Vec<SecondaryFile>,
    outside_targets: Vec<OutsideTarget>,
    skipped_symlinks: u64,
    errors: Vec<String>,
}

#[derive(Debug)]
struct RawTarget {
    path: PathBuf,
    manifest: Option<PathBuf>,
    kind: String,
}

#[derive(Debug)]
struct TargetReport {
    path: PathBuf,
    manifest: Option<PathBuf>,
    kind: String,
    protected: bool,
    before_bytes: Option<u64>,
    after_bytes: Option<u64>,
    status: String,
}

#[derive(Debug)]
struct SecondaryDirectory {
    path: PathBuf,
    kind: String,
    bytes: Option<u64>,
}

#[derive(Debug)]
struct SecondaryFile {
    path: PathBuf,
    kind: String,
    bytes: u64,
}

#[derive(Debug)]
struct OutsideTarget {
    path: PathBuf,
    manifest: Option<PathBuf>,
    source: String,
}

#[derive(Debug)]
struct Report {
    root: PathBuf,
    mode: Mode,
    jobs: usize,
    measured: bool,
    targets: Vec<TargetReport>,
    secondary_directories: Vec<SecondaryDirectory>,
    secondary_files: Vec<SecondaryFile>,
    outside_targets: Vec<OutsideTarget>,
    skipped_symlinks: u64,
    reclaimed_bytes: u64,
    removed_profiling_files: u64,
    removed_log_files: u64,
    skipped_tracked_files: u64,
    errors: Vec<String>,
}

#[derive(Debug)]
struct CleanTask {
    target_index: usize,
    path: PathBuf,
    manifest: PathBuf,
    before_bytes: Option<u64>,
    covered_target_indices: Vec<usize>,
}

#[derive(Debug)]
struct CleanResult {
    target_index: usize,
    after_bytes: Option<u64>,
    reclaimed_bytes: u64,
    status: String,
    errors: Vec<String>,
}

#[derive(Debug)]
enum ParseResult {
    Options(Box<Options>),
    Help,
}

fn main() {
    let parsed = match parse_options(env::args()) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            eprintln!();
            print_usage();
            process::exit(2);
        }
    };

    let options = match parsed {
        ParseResult::Options(options) => *options,
        ParseResult::Help => {
            print_usage();
            return;
        }
    };

    throttle::set_enabled(options.throttle);
    throttle::lower_process_priority();
    if let Err(message) = run(options) {
        eprintln!("error: {message}");
        process::exit(1);
    }
}

fn run(options: Options) -> Result<(), String> {
    let root = fs::canonicalize(&options.root)
        .map_err(|error| format!("cannot resolve root {}: {error}", options.root.display()))?;
    if !root.is_dir() {
        return Err(format!("root is not a directory: {}", root.display()));
    }

    if let Some(usage_options) = &options.usage {
        let threads = if options.jobs_explicit {
            options.jobs
        } else {
            usage::default_threads()
        };
        return usage::run(&root, usage_options, options.json, threads);
    }

    if let Some(stale_options) = &options.stale {
        let threads = if options.jobs_explicit {
            options.jobs
        } else {
            default_scan_threads()
        };
        return stale::run(&root, stale_options, options.json, threads);
    }

    if let Some(compact_options) = &options.compact {
        let scan_threads = if options.jobs_explicit {
            options.jobs
        } else {
            default_scan_threads()
        };
        return compact::run(
            &root,
            compact_options,
            options.json,
            options.jobs,
            scan_threads,
        );
    }

    let scan_threads = if options.jobs_explicit {
        options.jobs
    } else {
        default_scan_threads()
    };

    let scan_started = Instant::now();
    if options.mode == Mode::Clean {
        eprintln!(
            "[scan] discovering cleanup candidates under {} ({scan_threads} threads)",
            root.display()
        );
    }
    let current_exe = fs::canonicalize(env::current_exe().unwrap_or_default()).ok();
    let home = env::var_os("HOME").map(PathBuf::from);
    let cargo_env = CargoEnv::from_env(home.as_deref());
    let log_policy = LogPolicy::from_home(home.as_deref());
    let mut discovery = discover_with_threads(
        &root,
        current_exe.as_deref(),
        options.secondary,
        &log_policy,
        &cargo_env,
        home.as_deref(),
        scan_threads,
    )?;
    if options.mode == Mode::Clean {
        eprintln!(
            "[scan] discovered {} target candidate(s) in {:.2}s",
            discovery.targets.len(),
            scan_started.elapsed().as_secs_f64()
        );
    }
    discovery
        .targets
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .secondary_directories
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .secondary_files
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .outside_targets
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery.errors.sort();

    let mut report = Report {
        root,
        mode: options.mode,
        jobs: options.jobs,
        measured: options.measure || options.mode == Mode::Clean,
        targets: discovery
            .targets
            .into_iter()
            .map(|target| {
                let status = target_status(&target.kind);
                TargetReport {
                    path: target.path,
                    manifest: target.manifest,
                    kind: target.kind,
                    protected: false,
                    before_bytes: None,
                    after_bytes: None,
                    status,
                }
            })
            .collect(),
        secondary_directories: discovery.secondary_directories,
        secondary_files: discovery.secondary_files,
        outside_targets: discovery.outside_targets,
        skipped_symlinks: discovery.skipped_symlinks,
        reclaimed_bytes: 0,
        removed_profiling_files: 0,
        removed_log_files: 0,
        skipped_tracked_files: 0,
        errors: discovery.errors,
    };

    let mut to_measure_indices = Vec::new();
    let keep_recent_cutoff = options
        .keep_recent
        .and_then(|window| SystemTime::now().checked_sub(window));
    for (index, target) in report.targets.iter_mut().enumerate() {
        target.protected = current_exe
            .as_deref()
            .is_some_and(|executable| executable.starts_with(&target.path));
        if target.protected {
            target.status = "protected-running-binary".to_string();
        } else {
            if let Some(cutoff) = keep_recent_cutoff {
                if (target.kind == "cargo-target" || target.kind == "orphan-rust-target")
                    && compact::newest_target_activity(&target.path)
                        .is_some_and(|modified| modified >= cutoff)
                {
                    target.status = "skipped-recent".to_string();
                }
            }
            if report.measured {
                to_measure_indices.push(index);
            }
        }
    }
    if !to_measure_indices.is_empty() {
        let measure_started = Instant::now();
        eprintln!(
            "[measure] measuring {} target candidate(s) with {scan_threads} thread(s)",
            to_measure_indices.len()
        );
        let paths: Vec<PathBuf> = to_measure_indices
            .iter()
            .map(|&index| report.targets[index].path.clone())
            .collect();
        let measured = measure_paths_parallel(&paths, scan_threads);
        for (index, result) in to_measure_indices.into_iter().zip(measured) {
            match result {
                Ok(bytes) => report.targets[index].before_bytes = Some(bytes),
                Err(error) => report.errors.push(format!(
                    "cannot measure {}: {error}",
                    report.targets[index].path.display()
                )),
            }
        }
        eprintln!(
            "[measure] finished in {:.2}s",
            measure_started.elapsed().as_secs_f64()
        );
    }

    if options.measure {
        let mut measured_roots = Vec::new();
        report.secondary_directories.sort_by(|left, right| {
            left.path
                .components()
                .count()
                .cmp(&right.path.components().count())
                .then_with(|| left.path.cmp(&right.path))
        });
        let mut sec_indices = Vec::new();
        for (index, directory) in report.secondary_directories.iter().enumerate() {
            if measured_roots
                .iter()
                .any(|root: &PathBuf| directory.path.starts_with(root))
            {
                continue;
            }
            measured_roots.push(directory.path.clone());
            sec_indices.push(index);
        }
        let sec_paths: Vec<PathBuf> = sec_indices
            .iter()
            .map(|&index| report.secondary_directories[index].path.clone())
            .collect();
        let sec_measured = measure_paths_parallel(&sec_paths, scan_threads);
        for (index, result) in sec_indices.into_iter().zip(sec_measured) {
            match result {
                Ok(bytes) => report.secondary_directories[index].bytes = Some(bytes),
                Err(error) => report.errors.push(format!(
                    "cannot measure {}: {error}",
                    report.secondary_directories[index].path.display()
                )),
            }
        }
        report
            .secondary_directories
            .sort_by(|left, right| left.path.cmp(&right.path));
    }

    if options.mode == Mode::Clean {
        apply_cargo_cleanup(&mut report, options.jobs);
        if options.clean_orphans {
            remove_orphan_targets(&mut report, options.jobs);
        }
        let mut tracked = TrackedFiles::default();
        let candidate_paths: Vec<PathBuf> = report
            .secondary_files
            .iter()
            .filter(|file| {
                (options.clean_profiling && file.kind == "profiling-output")
                    || (options.clean_logs && file.kind == "log-file")
            })
            .filter(|file| file.path.exists())
            .map(|file| file.path.clone())
            .collect();
        tracked.prefetch(
            candidate_paths.iter().map(PathBuf::as_path),
            options.jobs,
            &mut report.errors,
        );
        if options.clean_profiling {
            remove_profiling_files(&mut report, &mut tracked);
        }
        if options.clean_logs {
            remove_log_files(&mut report, &mut tracked);
        }
    }

    if options.json {
        print_json(&report);
    } else {
        print_human(&report, options.print_all);
    }

    if !report.errors.is_empty() {
        return Err(format!(
            "{} error(s) occurred; see the report above",
            report.errors.len()
        ));
    }
    Ok(())
}

fn target_status(kind: &str) -> String {
    match kind {
        "cargo-target" => "planned-cargo-clean",
        "orphan-rust-target" => "planned-orphan-clean",
        "protected-target" => "protected-running-binary",
        _ => "report-only",
    }
    .to_string()
}

fn parse_options<I>(args: I) -> Result<ParseResult, String>
where
    I: IntoIterator<Item = String>,
{
    let mut root = None;
    let mut mode = Mode::DryRun;
    let mut mode_was_set = false;
    let mut jobs = default_jobs();
    let mut jobs_explicit = false;
    let mut throttle = false;
    let mut usage_options = UsageOptions::default();
    let mut usage_requested = false;
    let mut stale_options = StaleOptions::default();
    let mut stale_requested = false;
    let mut stale_buckets: Vec<Bucket> = Vec::new();
    let mut compact_options = CompactOptions::default();
    let mut compact_requested = false;
    let mut keep_recent: Option<Duration> = None;
    let mut measure = false;
    let mut print_all = false;
    let mut json = false;
    let mut secondary = true;

    let mut arguments = args.into_iter().skip(1);
    while let Some(argument) = arguments.next() {
        // `--name=value` is accepted for every long option that takes a value.
        let (name, inline_value) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_string(), Some(value.to_string()))
            }
            _ => (argument.clone(), None),
        };
        match name.as_str() {
            "--help" | "-h" => return Ok(ParseResult::Help),
            "--dry-run" => {
                if mode_was_set && mode != Mode::DryRun {
                    return Err("--clean and --dry-run are mutually exclusive".to_string());
                }
                mode = Mode::DryRun;
                mode_was_set = true;
            }
            "--clean" => {
                if mode_was_set && mode != Mode::Clean {
                    return Err("--clean and --dry-run are mutually exclusive".to_string());
                }
                mode = Mode::Clean;
                mode_was_set = true;
            }
            "--jobs" | "-j" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                jobs = parse_jobs(&value)?;
                jobs_explicit = true;
            }
            "--stale" => stale_requested = true,
            "--stale-days" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                stale_options.stale_days = parse_count(&name, &value)? as u64;
                stale_requested = true;
            }
            "--only" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                for part in value.split(',') {
                    if !part.trim().is_empty() {
                        stale_buckets.push(Bucket::parse(part)?);
                    }
                }
                stale_requested = true;
            }
            "--stale-dir" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                stale_options.extra_dirs.push(PathBuf::from(value));
                stale_requested = true;
            }
            "--skip-pr-check" => {
                stale_options.skip_pr_check = true;
                stale_requested = true;
            }
            "--compact" => compact_requested = true,
            "--keep-units" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                let count = parse_count(&name, &value)?;
                compact_options.keep_units = (count > 0).then_some(count);
                compact_requested = true;
            }
            "--keep-toolchains" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                let count = parse_count(&name, &value)?;
                compact_options.keep_toolchains = (count > 0).then_some(count);
                compact_requested = true;
            }
            "--max-age" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                compact_options.max_age_days = Some(parse_count(&name, &value)? as u64);
                compact_requested = true;
            }
            "--max-size" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                compact_options.max_size_bytes = Some(usage::parse_size(&value)?);
                compact_requested = true;
            }
            "--keep-recent" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                keep_recent = Some(compact::parse_duration(&value)?);
            }
            "--usage" => usage_requested = true,
            "--top" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                usage_options.top = parse_jobs(&value)
                    .map_err(|_| format!("invalid --top value {value:?}; expected a positive integer"))?;
                usage_requested = true;
            }
            "--depth" | "-d" | "--max-depth" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                usage_options.max_depth = Some(parse_count(&name, &value)?);
                usage_requested = true;
            }
            "--min-depth" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                usage_options.min_depth = parse_count(&name, &value)?;
                usage_requested = true;
            }
            "--self" => {
                usage_options.by_self = true;
                usage_requested = true;
            }
            "--files" => {
                usage_options.files = true;
                usage_requested = true;
            }
            "--min-size" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                usage_options.min_size = usage::parse_size(&value)?;
                usage_requested = true;
            }
            "--older-than" => {
                let value = option_value(&name, inline_value, &mut arguments)?;
                usage_options.older_than_days = Some(parse_count(&name, &value)? as u64);
                usage_requested = true;
            }
            "--apparent" => {
                usage_options.apparent = true;
                usage_requested = true;
            }
            "--cross-fs" => {
                usage_options.cross_filesystems = true;
                usage_requested = true;
            }
            "--throttle" | "--background" => throttle = true,
            "--no-throttle" => throttle = false,
            "--portable-scan" => {
                usage_options.portable = true;
                usage_requested = true;
            }
            "--measure" => measure = true,
            "--secondary" => secondary = true,
            "--clean-orphans" | "--clean-profiling" | "--clean-logs" => {
                // Accepted for backwards compatibility; cleaned by default under --clean
            }
            "--all" => {
                print_all = true;
                secondary = true;
                usage_options.all = true;
            }
            "--json" => json = true,
            value if value.starts_with("-j") && value.len() > 2 && !value.starts_with("--") => {
                jobs = parse_jobs(&value[2..])?;
                jobs_explicit = true;
            }
            value if value.starts_with('-') => return Err(format!("unknown option: {argument}")),
            _ => {
                if root.replace(PathBuf::from(&argument)).is_some() {
                    return Err("only one root directory may be supplied".to_string());
                }
            }
        }
    }

    let is_clean = mode == Mode::Clean;
    if usage_requested && is_clean {
        return Err("usage options (--usage, --top, --depth, ...) cannot be combined with --clean".to_string());
    }
    if usage_requested && stale_requested {
        return Err("usage options (--usage, ...) cannot be combined with --stale".to_string());
    }
    if compact_requested && usage_requested {
        return Err("compact options (--compact, ...) cannot be combined with --usage".to_string());
    }
    if compact_requested && stale_requested {
        return Err("compact options (--compact, ...) cannot be combined with --stale".to_string());
    }
    if keep_recent.is_some() && (usage_requested || stale_requested || compact_requested) {
        return Err(
            "--keep-recent only applies to default/--clean mode (not --usage, --stale, or --compact)"
                .to_string(),
        );
    }
    if stale_requested {
        if let Some(env_dirs) = env::var_os("ARTIFACT_CLEANER_STALE_DIRS") {
            for path in env::split_paths(&env_dirs) {
                if !path.as_os_str().is_empty() && !stale_options.extra_dirs.contains(&path) {
                    stale_options.extra_dirs.push(path);
                }
            }
        }
        if !stale_buckets.is_empty() {
            stale_options.buckets = stale_buckets;
        }
        stale_options.clean = is_clean;
    }
    if compact_requested {
        compact_options.clean = is_clean;
    }

    Ok(ParseResult::Options(Box::new(Options {
        root: root.unwrap_or(env::current_dir().map_err(|error| error.to_string())?),
        mode,
        jobs,
        jobs_explicit,
        throttle,
        usage: usage_requested.then_some(usage_options),
        stale: stale_requested.then_some(stale_options),
        compact: compact_requested.then_some(compact_options),
        keep_recent,
        measure,
        secondary,
        clean_orphans: is_clean,
        clean_profiling: is_clean,
        clean_logs: is_clean,
        print_all,
        json,
    })))
}

fn option_value<I>(name: &str, inline: Option<String>, arguments: &mut I) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    inline
        .or_else(|| arguments.next())
        .ok_or_else(|| format!("{name} requires a value"))
}

fn parse_count(name: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("invalid {name} value {value:?}; expected a non-negative integer"))
}

fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(MAX_DEFAULT_JOBS)
}

fn default_scan_threads() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, MAX_DEFAULT_SCAN_THREADS)
}

fn parse_jobs(value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|jobs| *jobs > 0)
        .ok_or_else(|| format!("invalid --jobs value {value:?}; expected a positive integer"))
}

fn print_usage() {
    println!(
        "Usage: rust-artifact-cleaner [ROOT] [OPTIONS]\n\
\n\
Recursively plans or cleans Cargo targets, orphan targets, profiling outputs,\n\
and secondary log files below ROOT. Git-tracked files, Go module caches,\n\
~/Library, .rustup, .shiv, .cache/uv, agent session state, and\n\
database/Kafka data logs are kept.\n\
\n\
Options:\n\
  --dry-run             Plan only (default)\n\
  --clean               Clean discovered targets, orphans, profiling outputs, and logs\n\
                        (or apply pruning/compaction when combined with --stale or --compact)\n\
  --keep-recent DUR     Skip targets/build-dirs with build activity within DUR (e.g. 30m, 24h, 7d)\n\
  -j, --jobs N          Cargo/orphan workers (default: up to 8); scan threads (default: up to 12)\n\
  --measure             Measure candidate directories during dry-run\n\
  --throttle            Lower CPU/disk priority (nice 19, background QoS, throttled I/O)\n\
  --no-throttle         Run at normal priority (default)\n\
  --all                 Print every secondary candidate\n\
  --json                Emit a machine-readable report\n\
  -h, --help            Show this help\n\
\n\
Compaction mode (non-destructive dry-run by default; add --clean to apply; keeps hot builds warm):\n\
  --compact             Compact Cargo profile dirs (superseded .rcgu.o, stale rustc, excess hashes/caches)\n\
  --keep-units N        Keep newest N unit hashes per (package, target-kind) (default: 2; 0 = unlimited)\n\
  --keep-toolchains N   Keep newest N rustc toolchain hashes per profile (default: 1; 0 = unlimited)\n\
  --max-age DAYS        Also evict unreferenced units older than DAYS (always keeps latest build)\n\
  --max-size SIZE       Per-profile size cap, e.g. 8G (evicts oldest unreferenced units first)\n\
\n\
Stale-artifact mode (parallel audit by default; add --clean to prune; keeps hot caches):\n\
  --stale               Audit/prune stale buckets (worktrees, copilot-files, docker, rustup, extra-dirs)\n\
  --stale-days N        Age threshold in days (default: 30)\n\
  --only LIST           Comma-separated buckets: worktrees,copilot-files,docker,rustup,extra-dirs\n\
  --stale-dir PATH      Extra directory whose subdirs older than --stale-days are candidates (repeatable;\n\
                        also read from ARTIFACT_CLEANER_STALE_DIRS)\n\
  --skip-pr-check       Skip GitHub PR verification for clean >stale-days worktrees\n\
\n\
Disk-usage mode (read-only, fast parallel scan; any of these flags selects it):\n\
  --usage               Rank directories by on-disk size (default: top 10 children of ROOT)\n\
  --top N               Number of rows to print (default: 10)\n\
  -d, --depth N         Deepest directory level to rank (default: 1; 0 is ROOT itself)\n\
  --min-depth N         Shallowest level to rank (default: 1)\n\
  --self                Rank by bytes directly inside each directory, at any depth\n\
  --files               Also list the N largest files\n\
  --min-size SIZE       Only directories at least this big (500M, 1.5G, ...)\n\
  --older-than DAYS     Only directories whose newest file is at least DAYS old\n\
  --apparent            Use file lengths instead of allocated blocks\n\
  --cross-fs            Descend into other filesystems (default: stay on ROOT's)\n\
  --portable-scan       Skip macOS getattrlistbulk and use read_dir + stat (for comparison)\n\
  --all                 With --usage, print every matching directory"
    );
}

#[derive(Debug, Default)]
struct CargoEnv {
    cargo_home: Option<PathBuf>,
    cargo_cache_home: Option<PathBuf>,
    target_dir: Option<String>,
    build_dir: Option<String>,
}

impl CargoEnv {
    fn from_env(home: Option<&Path>) -> Self {
        let cargo_home = env::var_os("CARGO_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|home| home.join(".cargo")));
        let cargo_cache_home = env::var_os("CARGO_CACHE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| cargo_home.clone());
        let target_dir = env::var("CARGO_TARGET_DIR")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let build_dir = env::var("CARGO_BUILD_BUILD_DIR")
            .ok()
            .filter(|value| !value.trim().is_empty());
        Self {
            cargo_home,
            cargo_cache_home,
            target_dir,
            build_dir,
        }
    }
}

#[cfg(test)]
fn discover(
    root: &Path,
    current_exe: Option<&Path>,
    scan_secondary: bool,
    log_policy: &LogPolicy,
    cargo_env: &CargoEnv,
) -> Result<Discovery, String> {
    discover_with_threads(
        root,
        current_exe,
        scan_secondary,
        log_policy,
        cargo_env,
        None,
        default_scan_threads(),
    )
}

struct DiscoverShared<'a> {
    queue: Mutex<Vec<PathBuf>>,
    wakeup: Condvar,
    pending: AtomicUsize,
    idle: AtomicUsize,
    root: &'a Path,
    scan_secondary: bool,
    log_policy: &'a LogPolicy,
    prune_policy: PrunePolicy,
}

fn next_discover_dir(shared: &DiscoverShared<'_>) -> Option<PathBuf> {
    let mut queue = shared.queue.lock().expect("discover queue poisoned");
    loop {
        if let Some(dir) = queue.pop() {
            return Some(dir);
        }
        if shared.pending.load(Ordering::Acquire) == 0 {
            return None;
        }
        shared.idle.fetch_add(1, Ordering::AcqRel);
        queue = shared.wakeup.wait(queue).expect("discover queue poisoned");
        shared.idle.fetch_sub(1, Ordering::AcqRel);
    }
}

fn discover_worker(shared: &DiscoverShared<'_>) -> Discovery {
    throttle::background_current_thread();
    let mut local = Discovery::default();
    let mut lister = Lister::new(true, false);
    let mut stack: Vec<PathBuf> = Vec::new();
    let mut entries: Vec<(OsString, Kind, u64)> = Vec::new();
    let mut children: Vec<PathBuf> = Vec::new();

    loop {
        let directory = match stack.pop() {
            Some(dir) => dir,
            None => match next_discover_dir(shared) {
                Some(dir) => dir,
                None => break,
            },
        };

        entries.clear();
        children.clear();
        let listed = lister.list_light(&directory, &mut |entry| {
            entries.push((entry.name.to_os_string(), entry.kind, entry.apparent_bytes));
        });
        match listed {
            Ok(_) => {}
            Err(error) => {
                local
                    .errors
                    .push(format!("cannot read {}: {error}", directory.display()));
                finish_discover_task(shared, &mut stack, &mut children);
                continue;
            }
        }

        if directory != shared.root && !is_implicit_source_target(&directory) {
            match classify_direct_cargo_dir_light(&directory, &entries) {
                DirectCargoDir::CacheStore => {
                    finish_discover_task(shared, &mut stack, &mut children);
                    continue;
                }
                DirectCargoDir::ArtifactDir => {
                    local.targets.push(RawTarget {
                        path: directory,
                        manifest: None,
                        kind: "target".to_string(),
                    });
                    finish_discover_task(shared, &mut stack, &mut children);
                    continue;
                }
                DirectCargoDir::None => {}
            }
        }

        let dir_logs_protected = shared.scan_secondary
            && (holds_data_logs_light(&entries) || shared.log_policy.protects(&directory));

        for (name, kind, apparent_bytes) in entries.drain(..) {
            match kind {
                Kind::Symlink => {
                    local.skipped_symlinks += 1;
                }
                Kind::Directory => {
                    let path = directory.join(&name);
                    if is_cargo_home_cache_dir(&path) || shared.prune_policy.prunes(&path) {
                        continue;
                    }
                    let name_lossy = name.to_string_lossy();
                    if name_lossy == "target" {
                        if is_implicit_source_target(&path) {
                            continue;
                        }
                        local.targets.push(RawTarget {
                            path: path.clone(),
                            manifest: None,
                            kind: "target".to_string(),
                        });
                        // Do not recurse into confirmed Rust targets; continue into non-Rust `target/`
                        // containers so nested Cargo targets (e.g., `target/tools`) are still discovered.
                        if !has_rust_marker(&path) {
                            children.push(path);
                        }
                        continue;
                    }
                    if shared.scan_secondary {
                        if let Some(sec_kind) = secondary_directory_kind(&name_lossy) {
                            local.secondary_directories.push(SecondaryDirectory {
                                path: path.clone(),
                                kind: sec_kind.to_string(),
                                bytes: None,
                            });
                        }
                    }
                    if PRUNED_DIRECTORY_NAMES
                        .iter()
                        .any(|pruned| *pruned == name_lossy)
                    {
                        continue;
                    }
                    children.push(path);
                }
                Kind::File => {
                    if name == OsStr::new("Cargo.toml") {
                        local.manifests.push(directory.join(&name));
                    } else if shared.scan_secondary {
                        if let Some(sec_kind) = secondary_file_kind_from_name(&name) {
                            if sec_kind == "log-file" && dir_logs_protected {
                                continue;
                            }
                            local.secondary_files.push(SecondaryFile {
                                path: directory.join(&name),
                                kind: sec_kind.to_string(),
                                bytes: apparent_bytes,
                            });
                        }
                    }
                }
            }
        }

        finish_discover_task(shared, &mut stack, &mut children);
    }

    local
}

fn finish_discover_task(
    shared: &DiscoverShared<'_>,
    stack: &mut Vec<PathBuf>,
    children: &mut Vec<PathBuf>,
) {
    if !children.is_empty() {
        shared.pending.fetch_add(children.len(), Ordering::AcqRel);
        stack.append(children);
    }
    if stack.len() > 1 && shared.idle.load(Ordering::Acquire) > 0 {
        let donated: Vec<PathBuf> = stack.drain(..stack.len() / 2).collect();
        shared
            .queue
            .lock()
            .expect("discover queue poisoned")
            .extend(donated);
        shared.wakeup.notify_all();
    }
    if shared.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
        drop(shared.queue.lock().expect("discover queue poisoned"));
        shared.wakeup.notify_all();
    }
}

fn discover_with_threads(
    root: &Path,
    current_exe: Option<&Path>,
    scan_secondary: bool,
    log_policy: &LogPolicy,
    cargo_env: &CargoEnv,
    home: Option<&Path>,
    threads: usize,
) -> Result<Discovery, String> {
    let shared = DiscoverShared {
        queue: Mutex::new(vec![root.to_path_buf()]),
        wakeup: Condvar::new(),
        pending: AtomicUsize::new(1),
        idle: AtomicUsize::new(0),
        root,
        scan_secondary,
        log_policy,
        prune_policy: PrunePolicy::for_scan(root, home, log_policy),
    };

    let worker_count = threads.max(1);
    let locals: Vec<Discovery> = thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| scope.spawn(|| discover_worker(&shared)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("discover worker panicked"))
            .collect()
    });

    let mut discovery = Discovery::default();
    let mut seen_targets = BTreeSet::new();
    for local in locals {
        discovery.manifests.extend(local.manifests);
        for target in local.targets {
            if seen_targets.insert(target.path.clone()) {
                discovery.targets.push(target);
            }
        }
        discovery
            .secondary_directories
            .extend(local.secondary_directories);
        discovery.secondary_files.extend(local.secondary_files);
        discovery.skipped_symlinks += local.skipped_symlinks;
        discovery.errors.extend(local.errors);
    }

    discovery.manifests.sort();
    discovery.manifests.dedup();
    let manifests = discovery.manifests.clone();

    add_configured_targets(root, &manifests, cargo_env, &mut discovery);
    finalize_targets(root, current_exe, &mut discovery);
    Ok(discovery)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectCargoDir {
    None,
    ArtifactDir,
    CacheStore,
}

fn classify_direct_cargo_dir_light(
    directory: &Path,
    entries: &[(OsString, Kind, u64)],
) -> DirectCargoDir {
    let has_regular_file = |name: &str| {
        entries
            .iter()
            .any(|(entry_name, kind, _)| *kind == Kind::File && entry_name == OsStr::new(name))
    };

    if has_regular_file("CACHEDIR.TAG") && is_cargo_cachedir_tag(&directory.join("CACHEDIR.TAG")) {
        if is_cargo_cache_store_entries_light(directory, entries) {
            return DirectCargoDir::CacheStore;
        }
        return DirectCargoDir::ArtifactDir;
    }

    if (has_regular_file(".rustc_info.json") || has_regular_file(".future-incompat-report.json"))
        && !is_cargo_cache_store_entries_light(directory, entries)
    {
        return DirectCargoDir::ArtifactDir;
    }

    DirectCargoDir::None
}

fn is_cargo_home_cache_dir(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(OsStr::to_str),
        Some("registry") | Some("git")
    ) && path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|parent| parent == OsStr::new(".cargo"))
}

fn is_cargo_cache_store_entries_light(
    directory: &Path,
    entries: &[(OsString, Kind, u64)],
) -> bool {
    if is_cargo_home_cache_dir(directory) {
        return true;
    }
    let has_dir = |child: &str| {
        entries
            .iter()
            .any(|(name, kind, _)| *kind == Kind::Directory && name == OsStr::new(child))
    };
    match directory.file_name().and_then(OsStr::to_str) {
        Some("registry") => has_dir("index") || has_dir("cache") || has_dir("src"),
        Some("git") => has_dir("db") || has_dir("checkouts"),
        _ => false,
    }
}

fn is_cargo_cache_store(directory: &Path) -> bool {
    if is_cargo_home_cache_dir(directory) {
        return true;
    }
    match directory.file_name().and_then(OsStr::to_str) {
        Some("registry") => {
            directory.join("index").is_dir()
                || directory.join("cache").is_dir()
                || directory.join("src").is_dir()
        }
        Some("git") => directory.join("db").is_dir() || directory.join("checkouts").is_dir(),
        _ => false,
    }
}

fn is_cargo_cachedir_tag(tag_path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(tag_path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(mut file) = fs::File::open(tag_path) else {
        return false;
    };
    let mut buffer = [0u8; 512];
    let Ok(bytes_read) = file.read(&mut buffer) else {
        return false;
    };
    let contents = String::from_utf8_lossy(&buffer[..bytes_read]);
    contents.starts_with("Signature: 8a477f597d28d172789f06886806bc55")
        && contents.to_ascii_lowercase().contains("created by cargo")
}

/// Storage engines name data files `*.log`: LevelDB/RocksDB write-ahead logs sit beside
/// `CURRENT` and `MANIFEST-*`, and Kafka partition segments sit beside offset indexes.
fn holds_data_logs_light(entries: &[(OsString, Kind, u64)]) -> bool {
    let mut has_current = false;
    let mut has_manifest = false;
    for (name, _, _) in entries {
        if name == OsStr::new("CURRENT") {
            has_current = true;
            if has_manifest {
                return true;
            }
            continue;
        }
        if name == OsStr::new("leader-epoch-checkpoint") || name == OsStr::new("partition.metadata")
        {
            return true;
        }
        let s = name.to_string_lossy();
        if s.starts_with("MANIFEST-") {
            has_manifest = true;
            if has_current {
                return true;
            }
        } else if s.ends_with(".timeindex") {
            return true;
        }
    }
    false
}

fn is_implicit_source_target(path: &Path) -> bool {
    path.parent()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .is_some_and(|name| RUST_SOURCE_DIRECTORY_NAMES.contains(&name))
}

fn secondary_directory_kind(name: &str) -> Option<&'static str> {
    SECONDARY_DIRECTORY_KINDS
        .iter()
        .find_map(|(directory_name, kind)| (*directory_name == name).then_some(*kind))
}

fn secondary_file_kind_from_name(name: &OsStr) -> Option<&'static str> {
    let file_name = name.to_string_lossy();
    if let Some((_, ext)) = file_name.rsplit_once('.') {
        if ext.eq_ignore_ascii_case("profraw")
            || ext.eq_ignore_ascii_case("profdata")
            || ext.eq_ignore_ascii_case("gcda")
            || ext.eq_ignore_ascii_case("gcno")
        {
            return Some("profiling-output");
        }
        if ext.eq_ignore_ascii_case("rlib") || ext.eq_ignore_ascii_case("rmeta") {
            return Some("non-target-rust-output");
        }
        if ext.eq_ignore_ascii_case("log") || ext.eq_ignore_ascii_case("out") {
            return Some("log-file");
        }
    }
    if file_name.contains(".log.") || file_name.contains(".out.") {
        Some("log-file")
    } else {
        None
    }
}

fn add_configured_targets(
    root: &Path,
    manifests: &[PathBuf],
    cargo_env: &CargoEnv,
    discovery: &mut Discovery,
) {
    let mut configs = BTreeSet::new();
    let mut known_targets = discovery
        .targets
        .iter()
        .filter_map(|target| fs::canonicalize(&target.path).ok())
        .collect::<BTreeSet<_>>();
    let mut known_outside_targets = BTreeSet::new();
    let cargo_cache_home = cargo_env
        .cargo_cache_home
        .as_deref()
        .or(cargo_env.cargo_home.as_deref());

    for manifest in manifests {
        let mut directory = manifest.parent();
        while let Some(current) = directory {
            if !current.starts_with(root) {
                break;
            }
            for config in [
                current.join(".cargo/config.toml"),
                current.join(".cargo/config"),
            ] {
                if configs.insert(config.clone()) {
                    add_targets_from_config(
                        root,
                        Some(manifest),
                        &config,
                        cargo_cache_home,
                        discovery,
                        &mut known_targets,
                        &mut known_outside_targets,
                    );
                }
            }
            if current == root {
                break;
            }
            directory = current.parent();
        }
    }

    if !manifests.is_empty() {
        if let Some(cargo_home) = cargo_env.cargo_home.as_deref() {
            for config in [cargo_home.join("config.toml"), cargo_home.join("config")] {
                if configs.insert(config.clone()) {
                    add_targets_from_config(
                        root,
                        None,
                        &config,
                        cargo_cache_home,
                        discovery,
                        &mut known_targets,
                        &mut known_outside_targets,
                    );
                }
            }
        }
    }

    if let Some(value) = cargo_env.target_dir.as_deref() {
        let path = PathBuf::from(value);
        let path = if path.is_absolute() {
            path
        } else {
            env::current_dir()
                .unwrap_or_else(|_| root.to_path_buf())
                .join(path)
        };
        add_target_path(
            root,
            &path,
            None,
            "CARGO_TARGET_DIR",
            discovery,
            &mut known_targets,
            &mut known_outside_targets,
        );
    }

    if let Some(value) = cargo_env.build_dir.as_deref() {
        let base = env::current_dir().unwrap_or_else(|_| root.to_path_buf());
        add_configured_build_dir(
            root,
            value,
            &base,
            None,
            cargo_cache_home,
            "CARGO_BUILD_BUILD_DIR",
            discovery,
            &mut known_targets,
            &mut known_outside_targets,
        );
    }
}

fn add_targets_from_config(
    root: &Path,
    manifest: Option<&Path>,
    config: &Path,
    cargo_cache_home: Option<&Path>,
    discovery: &mut Discovery,
    known_targets: &mut BTreeSet<PathBuf>,
    known_outside_targets: &mut BTreeSet<PathBuf>,
) {
    let contents = match fs::read_to_string(config) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            discovery
                .errors
                .push(format!("cannot read {}: {error}", config.display()));
            return;
        }
    };

    let (target_dirs, build_dirs) = parse_configured_build_dirs(&contents);
    let config_base = config
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    for target_dir in target_dirs {
        let path = if Path::new(&target_dir).is_absolute() {
            PathBuf::from(&target_dir)
        } else {
            config_base.join(&target_dir)
        };
        add_target_path(
            root,
            &path,
            manifest,
            &format!("{}: target-dir", config.display()),
            discovery,
            known_targets,
            known_outside_targets,
        );
    }

    for build_dir in build_dirs {
        add_configured_build_dir(
            root,
            &build_dir,
            config_base,
            manifest,
            cargo_cache_home,
            &format!("{}: build-dir", config.display()),
            discovery,
            known_targets,
            known_outside_targets,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn add_configured_build_dir(
    root: &Path,
    template: &str,
    base_dir: &Path,
    manifest: Option<&Path>,
    cargo_cache_home: Option<&Path>,
    source: &str,
    discovery: &mut Discovery,
    known_targets: &mut BTreeSet<PathBuf>,
    known_outside_targets: &mut BTreeSet<PathBuf>,
) {
    let mut expanded = template.to_string();
    if let Some(cache_home) = cargo_cache_home {
        expanded = expanded.replace("{cargo-cache-home}", &cache_home.display().to_string());
    }
    if let Some(workspace_root) = manifest.and_then(Path::parent) {
        expanded = expanded.replace("{workspace-root}", &workspace_root.display().to_string());
    }

    if let Some(placeholder_pos) = expanded.find('{') {
        // Templated build-dir (e.g. `{cargo-cache-home}/build/{workspace-path-hash}`):
        // resolve the static container directory before the template placeholder.
        let prefix = expanded[..placeholder_pos].trim_end_matches(['/', '\\']);
        if prefix.is_empty() {
            return;
        }
        let path = if Path::new(prefix).is_absolute() {
            PathBuf::from(prefix)
        } else {
            base_dir.join(prefix)
        };
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) if canonical.is_dir() => canonical,
            Ok(_) => return,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                discovery.errors.push(format!(
                    "cannot inspect configured build-dir {}: {error}",
                    path.display()
                ));
                return;
            }
        };
        // Inside root, individual hashed build directories are discovered directly by the walk.
        if !canonical.starts_with(root) && known_outside_targets.insert(canonical.clone()) {
            discovery.outside_targets.push(OutsideTarget {
                path: canonical,
                manifest: None,
                source: source.to_string(),
            });
        }
        return;
    }

    let path = if Path::new(&expanded).is_absolute() {
        PathBuf::from(&expanded)
    } else {
        base_dir.join(&expanded)
    };
    add_target_path(
        root,
        &path,
        manifest,
        source,
        discovery,
        known_targets,
        known_outside_targets,
    );
}

#[cfg(test)]
fn parse_configured_target_dirs(contents: &str) -> Vec<String> {
    parse_configured_build_dirs(contents).0
}

fn parse_configured_build_dirs(contents: &str) -> (Vec<String>, Vec<String>) {
    let mut in_build_section = false;
    let mut target_dirs = Vec::new();
    let mut build_dirs = Vec::new();

    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_build_section = line.trim_matches(['[', ']'].as_ref()) == "build";
            continue;
        }
        if !in_build_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key != "target-dir" && key != "build-dir" {
            continue;
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            });
        if let Some(value) = value {
            if key == "target-dir" {
                target_dirs.push(value.to_string());
            } else {
                build_dirs.push(value.to_string());
            }
        }
    }

    (target_dirs, build_dirs)
}

fn add_target_path(
    root: &Path,
    path: &Path,
    manifest: Option<&Path>,
    source: &str,
    discovery: &mut Discovery,
    known_targets: &mut BTreeSet<PathBuf>,
    known_outside_targets: &mut BTreeSet<PathBuf>,
) {
    let canonical = match fs::canonicalize(path) {
        Ok(canonical) if canonical.is_dir() => canonical,
        Ok(_) => return,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            discovery.errors.push(format!(
                "cannot inspect configured target {}: {error}",
                path.display()
            ));
            return;
        }
    };

    if !canonical.starts_with(root) {
        if known_outside_targets.insert(canonical.clone()) {
            discovery.outside_targets.push(OutsideTarget {
                path: canonical,
                manifest: manifest.map(Path::to_path_buf),
                source: source.to_string(),
            });
        }
        return;
    }

    if !known_targets.insert(canonical.clone()) {
        if let Some(existing) = discovery.targets.iter_mut().find(|target| {
            fs::canonicalize(&target.path).ok().as_deref() == Some(canonical.as_path())
        }) {
            existing.kind = "configured-target".to_string();
            if existing.manifest.is_none() {
                existing.manifest = manifest.map(Path::to_path_buf);
            }
        }
        return;
    }

    discovery.targets.push(RawTarget {
        path: canonical,
        manifest: manifest.map(Path::to_path_buf),
        kind: "configured-target".to_string(),
    });
}

fn finalize_targets(root: &Path, current_exe: Option<&Path>, discovery: &mut Discovery) {
    let mut cache = BTreeMap::new();
    for target in &mut discovery.targets {
        let explicitly_configured = target.kind == "configured-target";
        if target.manifest.is_none() {
            target.manifest = nearest_manifest(&target.path, root, &mut cache);
        }
        let has_build_markers = has_rust_marker(&target.path);
        if target.manifest.is_some() && (explicitly_configured || has_build_markers) {
            target.kind = "cargo-target".to_string();
        } else if has_build_markers {
            target.kind = "orphan-rust-target".to_string();
        } else {
            target.kind = "non-rust-target".to_string();
        }
        if current_exe.is_some_and(|executable| executable.starts_with(&target.path)) {
            target.kind = "protected-target".to_string();
        }
    }

    // Do not also report a discovered Rust target/build dir (or anything inside it) as a
    // generic secondary directory such as `build-tree` or `output-tree`.
    let rust_target_paths = discovery
        .targets
        .iter()
        .filter(|target| target.kind != "non-rust-target")
        .map(|target| target.path.clone())
        .collect::<Vec<_>>();
    if !rust_target_paths.is_empty() {
        discovery.secondary_directories.retain(|directory| {
            !rust_target_paths
                .iter()
                .any(|target_path| directory.path.starts_with(target_path))
        });
    }
}

fn nearest_manifest(
    target: &Path,
    root: &Path,
    cache: &mut BTreeMap<PathBuf, Option<PathBuf>>,
) -> Option<PathBuf> {
    let start = target.parent()?.to_path_buf();
    if let Some(manifest) = cache.get(&start) {
        return manifest.clone();
    }

    let mut directory = Some(start.clone());
    let result = loop {
        let Some(current) = directory else {
            break None;
        };
        if !current.starts_with(root) {
            break None;
        }
        let manifest = current.join("Cargo.toml");
        if manifest.is_file() {
            break Some(manifest);
        }
        if current == root {
            break None;
        }
        directory = current.parent().map(Path::to_path_buf);
    };
    cache.insert(start, result.clone());
    result
}

fn has_rust_marker(target: &Path) -> bool {
    if is_cargo_cache_store(target) {
        return false;
    }
    if target.join(".rustc_info.json").is_file()
        || target.join(".future-incompat-report.json").is_file()
        || is_cargo_cachedir_tag(&target.join("CACHEDIR.TAG"))
    {
        return true;
    }
    has_cargo_profile_marker(target, 0)
}

fn has_cargo_profile_marker(dir: &Path, depth: usize) -> bool {
    const PROFILE_MARKERS: &[&str] = &[
        ".cargo-lock",
        ".cargo-artifact-lock",
        ".cargo-build-lock",
        ".fingerprint",
    ];
    for profile in ["debug", "release"] {
        let profile_dir = dir.join(profile);
        if profile_dir.join("deps").is_dir() {
            return true;
        }
        if PROFILE_MARKERS
            .iter()
            .any(|marker| fs::symlink_metadata(profile_dir.join(marker)).is_ok())
        {
            return true;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let child = entry.path();
        if PROFILE_MARKERS
            .iter()
            .any(|marker| fs::symlink_metadata(child.join(marker)).is_ok())
        {
            return true;
        }
        if depth == 0
            && !child.join("CACHEDIR.TAG").is_file()
            && !child.join(".rustc_info.json").is_file()
            && !child.join(".future-incompat-report.json").is_file()
            && has_cargo_profile_marker(&child, 1)
        {
            return true;
        }
    }
    false
}

fn measure_path(path: &Path, errors: &mut Vec<String>) -> Option<u64> {
    match directory_size(path) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            errors.push(format!("cannot measure {}: {error}", path.display()));
            None
        }
    }
}

fn directory_size(path: &Path) -> io::Result<u64> {
    let mut lister = Lister::new(true, false);
    directory_size_with_lister(path, &mut lister)
}

fn directory_size_with_lister(path: &Path, lister: &mut Lister) -> io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(0);
    }
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        return Ok(0);
    }

    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        lister.list_light(&dir, &mut |entry| match entry.kind {
            Kind::Symlink => {}
            Kind::Directory => stack.push(dir.join(entry.name)),
            Kind::File => total = total.saturating_add(entry.apparent_bytes),
        })?;
    }
    Ok(total)
}

/// Measures multiple roots in parallel using work-stealing across both roots
/// and their subdirectories (so even a single multi-GB target scales across cores).
fn measure_paths_parallel(paths: &[PathBuf], threads: usize) -> Vec<io::Result<u64>> {
    if paths.is_empty() {
        return Vec::new();
    }
    let count = paths.len();
    let totals: Vec<std::sync::atomic::AtomicU64> =
        (0..count).map(|_| std::sync::atomic::AtomicU64::new(0)).collect();
    let first_errors: Mutex<Vec<Option<io::Error>>> =
        Mutex::new((0..count).map(|_| None).collect());

    let mut initial_tasks: Vec<(usize, PathBuf)> = Vec::new();
    for (idx, path) in paths.iter().enumerate() {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {}
            Ok(meta) if meta.is_file() => {
                totals[idx].store(meta.len(), Ordering::Relaxed);
            }
            Ok(meta) if meta.is_dir() => {
                initial_tasks.push((idx, path.clone()));
            }
            Ok(_) => {}
            Err(err) => {
                first_errors.lock().expect("measure error lock poisoned")[idx] = Some(err);
            }
        }
    }

    if !initial_tasks.is_empty() {
        let pending = AtomicUsize::new(initial_tasks.len());
        let idle = AtomicUsize::new(0);
        let queue = Mutex::new(initial_tasks);
        let wakeup = Condvar::new();
        let worker_count = threads.max(1);

        thread::scope(|scope| {
            for _ in 0..worker_count {
                let queue = &queue;
                let wakeup = &wakeup;
                let pending = &pending;
                let idle = &idle;
                let totals = &totals;
                let first_errors = &first_errors;
                scope.spawn(move || {
                    throttle::background_current_thread();
                    let mut lister = Lister::new(true, false);
                    let mut stack: Vec<(usize, PathBuf)> = Vec::new();
                    let mut children: Vec<(usize, PathBuf)> = Vec::new();
                    loop {
                        let (root_idx, dir) = match stack.pop() {
                            Some(item) => item,
                            None => {
                                let mut guard = queue.lock().expect("measure queue poisoned");
                                loop {
                                    if let Some(item) = guard.pop() {
                                        break item;
                                    }
                                    if pending.load(Ordering::Acquire) == 0 {
                                        return;
                                    }
                                    idle.fetch_add(1, Ordering::AcqRel);
                                    guard = wakeup.wait(guard).expect("measure queue poisoned");
                                    idle.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                        };

                        children.clear();
                        let mut dir_bytes = 0u64;
                        let listed = lister.list_light(&dir, &mut |entry| match entry.kind {
                            Kind::Symlink => {}
                            Kind::Directory => children.push((root_idx, dir.join(entry.name))),
                            Kind::File => dir_bytes = dir_bytes.saturating_add(entry.apparent_bytes),
                        });
                        match listed {
                            Ok(_) => {
                                if dir_bytes > 0 {
                                    totals[root_idx].fetch_add(dir_bytes, Ordering::Relaxed);
                                }
                            }
                            Err(err) => {
                                let mut errs = first_errors.lock().expect("measure error lock poisoned");
                                if errs[root_idx].is_none() {
                                    errs[root_idx] = Some(err);
                                }
                            }
                        }

                        if !children.is_empty() {
                            pending.fetch_add(children.len(), Ordering::AcqRel);
                            stack.append(&mut children);
                        }
                        if stack.len() > 1 && idle.load(Ordering::Acquire) > 0 {
                            let donated: Vec<(usize, PathBuf)> =
                                stack.drain(..stack.len() / 2).collect();
                            queue.lock().expect("measure queue poisoned").extend(donated);
                            wakeup.notify_all();
                        }
                        if pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                            drop(queue.lock().expect("measure queue poisoned"));
                            wakeup.notify_all();
                        }
                    }
                });
            }
        });
    }

    let errors = first_errors.into_inner().expect("measure error lock poisoned");
    totals
        .into_iter()
        .zip(errors)
        .map(|(total, err)| match err {
            Some(err) => Err(err),
            None => Ok(total.load(Ordering::Relaxed)),
        })
        .collect()
}

fn apply_cargo_cleanup(report: &mut Report, jobs: usize) {
    let tasks = plan_cargo_clean_tasks(report);

    if tasks.is_empty() {
        eprintln!("[clean] no Cargo targets require cleanup");
        return;
    }

    let worker_count = jobs.max(1).min(tasks.len());
    eprintln!(
        "[clean] running {} Cargo clean task(s) with {} worker(s)",
        tasks.len(),
        worker_count
    );
    let (results, panicked_workers) =
        execute_clean_tasks(&tasks, worker_count, run_cargo_clean_task);
    let completed_targets = results
        .iter()
        .map(|result| result.target_index)
        .collect::<BTreeSet<_>>();

    for result in results {
        let covered_target_indices = tasks
            .iter()
            .find(|task| task.target_index == result.target_index)
            .map(|task| task.covered_target_indices.clone())
            .unwrap_or_default();
        let parent_path = report.targets[result.target_index].path.clone();
        let parent_status = result.status.clone();
        let target = &mut report.targets[result.target_index];
        target.after_bytes = result.after_bytes;
        target.status = result.status;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(result.reclaimed_bytes);
        report.errors.extend(result.errors);
        update_covered_targets(report, &parent_path, &parent_status, &covered_target_indices);
    }

    if panicked_workers > 0 {
        report.errors.push(format!(
            "{panicked_workers} Cargo cleanup worker(s) panicked"
        ));
        for task in &tasks {
            if completed_targets.contains(&task.target_index) {
                continue;
            }
            report.targets[task.target_index].status = "worker-panicked".to_string();
            report.errors.push(format!(
                "Cargo cleanup worker did not return a result for {}",
                task.path.display()
            ));
            for covered_target_index in &task.covered_target_indices {
                report.targets[*covered_target_index].status = "worker-panicked".to_string();
            }
        }
    }
    eprintln!("[clean] all Cargo clean workers finished");
}

fn plan_cargo_clean_tasks(report: &mut Report) -> Vec<CleanTask> {
    let mut commands = BTreeSet::new();
    let mut tasks = Vec::new();
    for (target_index, target) in report.targets.iter_mut().enumerate() {
        if target.protected || target.status == "skipped-recent" {
            continue;
        }
        if target.kind != "cargo-target" {
            if target.kind != "orphan-rust-target" {
                target.status = "report-only".to_string();
            }
            continue;
        }
        let Some(manifest) = target.manifest.clone() else {
            target.status = "report-only-missing-manifest".to_string();
            report.errors.push(format!(
                "Cargo target has no manifest: {}",
                target.path.display()
            ));
            continue;
        };
        let command_key = (manifest.clone(), target.path.clone());
        if !commands.insert(command_key) {
            target.status = "deduplicated".to_string();
            continue;
        }
        if !target.path.exists() {
            if let Some(before) = target.before_bytes {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(before);
                target.after_bytes = Some(0);
            }
            target.status = "already-absent".to_string();
            continue;
        }

        if let Some(parent_task) = tasks
            .iter_mut()
            .find(|task: &&mut CleanTask| target.path.starts_with(&task.path))
        {
            target.status = "covered-by-parent-target".to_string();
            parent_task.covered_target_indices.push(target_index);
            continue;
        }

        tasks.push(CleanTask {
            target_index,
            path: target.path.clone(),
            manifest,
            before_bytes: target.before_bytes,
            covered_target_indices: Vec::new(),
        });
    }

    tasks
}

fn update_covered_targets(
    report: &mut Report,
    parent_path: &Path,
    parent_status: &str,
    covered_target_indices: &[usize],
) {
    if parent_status == "skipped-busy-cargo-lock" || parent_status == "unsafe-profile-skipped" {
        for &covered_target_index in covered_target_indices {
            let target = &mut report.targets[covered_target_index];
            target.after_bytes = target.before_bytes;
            target.status = parent_status.to_string();
        }
        return;
    }
    for covered_target_index in covered_target_indices {
        let covered_path = report.targets[*covered_target_index].path.clone();
        if !covered_path.exists() {
            report.targets[*covered_target_index].after_bytes = Some(0);
            report.targets[*covered_target_index].status = "cleaned-by-parent-target".to_string();
            continue;
        }

        report.targets[*covered_target_index].after_bytes =
            measure_path(&covered_path, &mut report.errors);
        report.targets[*covered_target_index].status = "covered-target-remains".to_string();
        report.errors.push(format!(
            "contained target {} remains after cleaning parent target {}",
            covered_path.display(),
            parent_path.display()
        ));
    }
}

struct ManifestScheduler {
    pending: Vec<usize>,
    active_manifests: BTreeSet<PathBuf>,
    dispatched: usize,
}

struct ActiveManifestGuard<'a> {
    state: &'a (Mutex<ManifestScheduler>, Condvar),
    manifest: PathBuf,
}

impl Drop for ActiveManifestGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.0.lock() {
            guard.active_manifests.remove(&self.manifest);
            self.state.1.notify_all();
        }
    }
}

fn execute_clean_tasks<F>(tasks: &[CleanTask], jobs: usize, execute: F) -> (Vec<CleanResult>, usize)
where
    F: Fn(&CleanTask, usize, usize, usize) -> CleanResult + Sync,
{
    if tasks.is_empty() {
        return (Vec::new(), 0);
    }

    let worker_count = jobs.max(1).min(tasks.len());
    let scheduler = (
        Mutex::new(ManifestScheduler {
            pending: (0..tasks.len()).collect(),
            active_manifests: BTreeSet::new(),
            dispatched: 0,
        }),
        Condvar::new(),
    );
    let (sender, receiver) = mpsc::channel();
    let mut results = Vec::with_capacity(tasks.len());

    let panicked_workers = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(worker_count);
        for worker_id in 1..=worker_count {
            let sender = sender.clone();
            let scheduler = &scheduler;
            let execute = &execute;
            workers.push(scope.spawn(move || loop {
                let (task, task_number, _guard) = {
                    let Ok(mut state) = scheduler.0.lock() else {
                        break;
                    };
                    loop {
                        if state.pending.is_empty() {
                            return;
                        }
                        if let Some(pos) = state.pending.iter().position(|&idx| {
                            !state.active_manifests.contains(&tasks[idx].manifest)
                        }) {
                            let task_position = state.pending.remove(pos);
                            let task = &tasks[task_position];
                            state.active_manifests.insert(task.manifest.clone());
                            state.dispatched += 1;
                            let task_number = state.dispatched;
                            let guard = ActiveManifestGuard {
                                state: scheduler,
                                manifest: task.manifest.clone(),
                            };
                            break (task, task_number, guard);
                        }
                        let Ok(next_state) = scheduler.1.wait(state) else {
                            return;
                        };
                        state = next_state;
                    }
                };
                let result = execute(task, worker_id, task_number, tasks.len());
                drop(_guard);
                if sender.send(result).is_err() {
                    break;
                }
            }));
        }
        drop(sender);
        results.extend(receiver);
        workers
            .into_iter()
            .map(|worker| worker.join().is_err())
            .filter(|panicked| *panicked)
            .count()
    });

    results.sort_by_key(|result| result.target_index);
    (results, panicked_workers)
}

fn run_cargo_clean_task(
    task: &CleanTask,
    worker_id: usize,
    task_number: usize,
    task_count: usize,
) -> CleanResult {
    let prefix = format!("[clean {task_number}/{task_count} worker {worker_id}]");
    let started = Instant::now();
    eprintln!(
        "{prefix} starting cargo clean --manifest-path {} --target-dir {}",
        task.manifest.display(),
        task.path.display()
    );

    let mut errors = Vec::new();
    match compact::try_lock_target(&task.path) {
        Ok(Some(locks)) => {
            // Release locks before handing off to `cargo clean`, which takes its own locks.
            drop(locks);
        }
        Ok(None) => {
            eprintln!(
                "{prefix} skipped {} (Cargo lock held by active build)",
                task.path.display()
            );
            return CleanResult {
                target_index: task.target_index,
                after_bytes: task.before_bytes,
                reclaimed_bytes: 0,
                status: "skipped-busy-cargo-lock".to_string(),
                errors,
            };
        }
        Err(error) => {
            errors.push(format!(
                "refusing unsafe Cargo profile in {}: {error}",
                task.path.display()
            ));
            eprintln!(
                "{prefix} skipped {} due to unsafe profile: {error}",
                task.path.display()
            );
            return CleanResult {
                target_index: task.target_index,
                after_bytes: task.before_bytes,
                reclaimed_bytes: 0,
                status: "unsafe-profile-skipped".to_string(),
                errors,
            };
        }
    }

    let mut command = Command::new("cargo");
    if let Some(manifest_dir) = task.manifest.parent().filter(|dir| dir.is_dir()) {
        command.current_dir(manifest_dir);
    }
    command
        .arg("clean")
        .arg("--manifest-path")
        .arg(&task.manifest)
        .arg("--target-dir")
        .arg(&task.path)
        .env("CARGO_TERM_COLOR", "never")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let status = "cargo-not-started".to_string();
            errors.push(format!(
                "cannot run cargo clean for {}: {error}",
                task.manifest.display()
            ));
            eprintln!(
                "{prefix} finished with {status} after {:.2?}",
                started.elapsed()
            );
            return CleanResult {
                target_index: task.target_index,
                after_bytes: None,
                reclaimed_bytes: 0,
                status,
                errors,
            };
        }
    };

    let mut stream_workers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stream_workers.push((
            "stdout",
            spawn_output_forwarder(stdout, format!("{prefix} cargo:stdout")),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        stream_workers.push((
            "stderr",
            spawn_output_forwarder(stderr, format!("{prefix} cargo:stderr")),
        ));
    }

    let wait_result = child.wait();
    for (stream_name, stream_worker) in stream_workers {
        match stream_worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(format!(
                "cannot stream Cargo {stream_name} for {}: {error}",
                task.manifest.display()
            )),
            Err(_) => errors.push(format!(
                "Cargo {stream_name} streaming worker panicked for {}",
                task.manifest.display()
            )),
        }
    }

    let (status, after_bytes, reclaimed_bytes) = match wait_result {
        Ok(exit_status) if exit_status.success() => {
            let after_bytes = if task.path.exists() {
                measure_path(&task.path, &mut errors)
            } else {
                Some(0)
            };
            let reclaimed_bytes = task
                .before_bytes
                .unwrap_or(0)
                .saturating_sub(after_bytes.unwrap_or(0));
            let status = if task.path.exists() {
                errors.push(format!(
                    "cargo clean succeeded but target remains: {}",
                    task.path.display()
                ));
                "cleaned-partially"
            } else {
                "cleaned"
            };
            (status.to_string(), after_bytes, reclaimed_bytes)
        }
        Ok(exit_status) => {
            let status = format!("cargo-failed-{}", exit_status.code().unwrap_or(-1));
            errors.push(format!(
                "cargo clean failed for {} with status {exit_status}",
                task.manifest.display()
            ));
            (status, None, 0)
        }
        Err(error) => {
            let status = "cargo-wait-failed".to_string();
            errors.push(format!(
                "cannot wait for cargo clean for {}: {error}",
                task.manifest.display()
            ));
            (status, None, 0)
        }
    };

    eprintln!(
        "{prefix} finished with {status}; reclaimed {}; elapsed {:.2?}",
        format_bytes(Some(reclaimed_bytes)),
        started.elapsed()
    );
    CleanResult {
        target_index: task.target_index,
        after_bytes,
        reclaimed_bytes,
        status,
        errors,
    }
}

fn spawn_output_forwarder<R>(reader: R, prefix: String) -> thread::JoinHandle<io::Result<()>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        forward_prefixed_output(reader, &prefix, |line| {
            let stderr = io::stderr();
            let mut stderr = stderr.lock();
            stderr.write_all(line)?;
            stderr.flush()
        })
    })
}

fn forward_prefixed_output<R, F>(reader: R, prefix: &str, mut emit: F) -> io::Result<()>
where
    R: Read,
    F: FnMut(&[u8]) -> io::Result<()>,
{
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let mut output = Vec::with_capacity(prefix.len() + line.len() + 2);
        output.extend_from_slice(prefix.as_bytes());
        output.push(b' ');
        output.extend_from_slice(&line);
        if !line.ends_with(b"\n") {
            output.push(b'\n');
        }
        emit(&output)?;
    }
}

#[derive(Debug)]
struct OrphanTask {
    target_index: usize,
    path: PathBuf,
    before_bytes: Option<u64>,
    covered_target_indices: Vec<usize>,
}

fn remove_dir_all_parallel(path: &Path, sub_threads: usize) -> io::Result<()> {
    if sub_threads <= 1 {
        return fs::remove_dir_all(path);
    }
    let entries: Vec<PathBuf> = match fs::read_dir(path) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if entries.len() > 1 {
        let workers = sub_threads.min(entries.len());
        let next = AtomicUsize::new(0);
        let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
        thread::scope(|scope| {
            for _ in 0..workers {
                let next = &next;
                let entries = &entries;
                let first_err = &first_err;
                scope.spawn(move || {
                    throttle::background_current_thread();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(entry) = entries.get(idx) else {
                            break;
                        };
                        let res = match fs::symlink_metadata(entry) {
                            Ok(meta) if meta.is_dir() => fs::remove_dir_all(entry),
                            Ok(_) => fs::remove_file(entry),
                            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                            Err(err) => Err(err),
                        };
                        if let Err(err) = res {
                            if err.kind() != io::ErrorKind::NotFound {
                                let mut guard = first_err.lock().expect("rm error lock poisoned");
                                if guard.is_none() {
                                    *guard = Some(err);
                                }
                            }
                        }
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().expect("rm error lock poisoned") {
            return Err(err);
        }
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_orphan_targets(report: &mut Report, jobs: usize) {
    let cleaned_ancestors = report
        .targets
        .iter()
        .filter(|target| {
            target.status == "cleaned" || target.status == "cleaned-by-parent-target"
        })
        .map(|target| target.path.clone())
        .collect::<Vec<_>>();

    let mut tasks: Vec<OrphanTask> = Vec::new();
    for (target_index, target) in report.targets.iter_mut().enumerate() {
        if target.kind != "orphan-rust-target"
            || target.protected
            || target.status == "skipped-recent"
        {
            continue;
        }
        let covered_by_cleaned_ancestor = cleaned_ancestors
            .iter()
            .any(|ancestor| target.path != *ancestor && target.path.starts_with(ancestor));
        if !target.path.exists() {
            target.after_bytes = Some(0);
            if covered_by_cleaned_ancestor {
                target.status = "cleaned-by-parent-target".to_string();
            } else {
                // Already deleted during `apply_cargo_cleanup` (e.g. a workspace's split
                // Cargo `build.build-dir` cleaned by `cargo clean`).
                report.reclaimed_bytes = report
                    .reclaimed_bytes
                    .saturating_add(target.before_bytes.unwrap_or(0));
                target.status = "cleaned-by-cargo-clean".to_string();
            }
            continue;
        }

        if let Some(parent_task) = tasks
            .iter_mut()
            .find(|task| target.path.starts_with(&task.path))
        {
            target.status = "covered-by-parent-target".to_string();
            parent_task.covered_target_indices.push(target_index);
            continue;
        }

        tasks.push(OrphanTask {
            target_index,
            path: target.path.clone(),
            before_bytes: target.before_bytes,
            covered_target_indices: Vec::new(),
        });
    }

    if tasks.is_empty() {
        return;
    }

    let worker_count = jobs.max(1).min(tasks.len());
    let sub_threads = (jobs.max(1) / worker_count).max(1);
    eprintln!(
        "[orphan] removing {} orphan Rust target/build dir(s) with {} worker(s)",
        tasks.len(),
        worker_count
    );

    let next_task = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel();
    let mut results = Vec::with_capacity(tasks.len());

    let panicked_workers = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(worker_count);
        for worker_id in 1..=worker_count {
            let sender = sender.clone();
            let next_task = &next_task;
            let tasks = &tasks;
            workers.push(scope.spawn(move || loop {
                let task_position = next_task.fetch_add(1, Ordering::Relaxed);
                let Some(task) = tasks.get(task_position) else {
                    break;
                };
                let prefix = format!(
                    "[orphan {}/{} worker {worker_id}]",
                    task_position + 1,
                    tasks.len()
                );
                let started = Instant::now();
                eprintln!(
                    "{prefix} removing {} ({})",
                    task.path.display(),
                    format_bytes(task.before_bytes)
                );
                let mut errors = Vec::new();
                let (status, after_bytes, reclaimed_bytes) =
                    match compact::try_lock_target(&task.path) {
                        Ok(Some(_cargo_locks)) => {
                            match remove_dir_all_parallel(&task.path, sub_threads) {
                                Ok(()) => (
                                    "orphan-removed".to_string(),
                                    Some(0),
                                    task.before_bytes.unwrap_or(0),
                                ),
                                Err(error) if error.kind() == io::ErrorKind::NotFound => (
                                    "orphan-removed".to_string(),
                                    Some(0),
                                    task.before_bytes.unwrap_or(0),
                                ),
                                Err(error) => {
                                    errors.push(format!(
                                        "cannot remove orphan target {}: {error}",
                                        task.path.display()
                                    ));
                                    ("orphan-remove-failed".to_string(), None, 0)
                                }
                            }
                        }
                        Ok(None) => (
                            "skipped-busy-cargo-lock".to_string(),
                            task.before_bytes,
                            0,
                        ),
                        Err(error) => {
                            errors.push(format!(
                                "refusing unsafe Cargo profile in {}: {error}",
                                task.path.display()
                            ));
                            (
                                "unsafe-profile-skipped".to_string(),
                                task.before_bytes,
                                0,
                            )
                        }
                    };
                eprintln!(
                    "{prefix} finished with {status}; reclaimed {}; elapsed {:.2?}",
                    format_bytes(Some(reclaimed_bytes)),
                    started.elapsed()
                );
                if sender
                    .send(CleanResult {
                        target_index: task.target_index,
                        after_bytes,
                        reclaimed_bytes,
                        status,
                        errors,
                    })
                    .is_err()
                {
                    break;
                }
            }));
        }
        drop(sender);
        results.extend(receiver);
        workers
            .into_iter()
            .map(|worker| worker.join().is_err())
            .filter(|panicked| *panicked)
            .count()
    });

    results.sort_by_key(|result| result.target_index);
    let completed = results
        .iter()
        .map(|result| result.target_index)
        .collect::<BTreeSet<_>>();
    for result in results {
        let covered_target_indices = tasks
            .iter()
            .find(|task| task.target_index == result.target_index)
            .map(|task| task.covered_target_indices.clone())
            .unwrap_or_default();
        let parent_path = report.targets[result.target_index].path.clone();
        let parent_status = result.status.clone();
        let target = &mut report.targets[result.target_index];
        target.after_bytes = result.after_bytes;
        target.status = result.status;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(result.reclaimed_bytes);
        report.errors.extend(result.errors);
        update_covered_targets(report, &parent_path, &parent_status, &covered_target_indices);
    }

    if panicked_workers > 0 {
        report.errors.push(format!(
            "{panicked_workers} orphan cleanup worker(s) panicked"
        ));
        for task in &tasks {
            if completed.contains(&task.target_index) {
                continue;
            }
            report.targets[task.target_index].status = "worker-panicked".to_string();
            report.errors.push(format!(
                "orphan cleanup worker did not return a result for {}",
                task.path.display()
            ));
            for covered_target_index in &task.covered_target_indices {
                report.targets[*covered_target_index].status = "worker-panicked".to_string();
            }
        }
    }
    eprintln!("[orphan] all orphan cleanup workers finished");
}

fn remove_profiling_files(report: &mut Report, tracked: &mut TrackedFiles) {
    for file in &report.secondary_files {
        if file.kind != "profiling-output" || !file.path.exists() {
            continue;
        }
        if tracked.protects(&file.path, &mut report.errors) {
            report.skipped_tracked_files += 1;
            continue;
        }
        match fs::remove_file(&file.path) {
            Ok(()) => {
                report.removed_profiling_files += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(file.bytes);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => report.errors.push(format!(
                "cannot remove profiling output {}: {error}",
                file.path.display()
            )),
        }
    }
}

fn remove_log_files(report: &mut Report, tracked: &mut TrackedFiles) {
    for file in &report.secondary_files {
        if file.kind != "log-file" || !file.path.exists() {
            continue;
        }
        if tracked.protects(&file.path, &mut report.errors) {
            report.skipped_tracked_files += 1;
            continue;
        }
        match fs::remove_file(&file.path) {
            Ok(()) => {
                report.removed_log_files += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(file.bytes);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => report.errors.push(format!(
                "cannot remove log file {}: {error}",
                file.path.display()
            )),
        }
    }
}

fn print_human(report: &Report, print_all: bool) {
    println!("root: {}", report.root.display());
    println!(
        "mode: {}",
        match report.mode {
            Mode::DryRun => "dry-run",
            Mode::Clean => "clean",
        }
    );
    println!("jobs: {}", report.jobs);
    println!("cargo targets: {}", report.targets.len());
    print_targets_human(report);
    print_secondary_human(report, print_all);
    println!("skipped symlinks: {}", report.skipped_symlinks);
    println!("reclaimed bytes: {}", report.reclaimed_bytes);
    if report.removed_profiling_files > 0 {
        println!(
            "removed profiling files: {}",
            report.removed_profiling_files
        );
    }
    if report.removed_log_files > 0 {
        println!("removed log files: {}", report.removed_log_files);
    }
    if report.skipped_tracked_files > 0 {
        println!(
            "skipped Git-tracked files: {}",
            report.skipped_tracked_files
        );
    }
    if !report.errors.is_empty() {
        println!("errors: {}", report.errors.len());
        for error in &report.errors {
            println!("  {error}");
        }
    }
}

fn print_targets_human(report: &Report) {
    for target in &report.targets {
        let manifest = target
            .manifest
            .as_deref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "  [{}] {} | manifest: {} | before: {}",
            target.status,
            target.path.display(),
            manifest,
            format_bytes(target.before_bytes)
        );
    }
}

fn print_secondary_human(report: &Report, print_all: bool) {
    let mut directory_counts = BTreeMap::<&str, (usize, u64, bool, bool)>::new();
    for directory in &report.secondary_directories {
        let entry = directory_counts.entry(&directory.kind).or_default();
        entry.0 += 1;
        match directory.bytes {
            Some(bytes) => {
                entry.1 = entry.1.saturating_add(bytes);
                entry.2 = true;
            }
            None => entry.3 = true,
        }
    }
    if !directory_counts.is_empty() {
        println!("secondary generated directories:");
        for (kind, (count, bytes, any_measured, any_unmeasured)) in directory_counts {
            let bytes = if !any_measured {
                format_bytes(None)
            } else if any_unmeasured {
                format!("at-least {}", format_bytes(Some(bytes)))
            } else {
                format_bytes(Some(bytes))
            };
            println!("  {kind}: {count} | bytes: {bytes}");
        }
        print_bounded_paths(
            "secondary directories",
            report
                .secondary_directories
                .iter()
                .map(|candidate| (&candidate.path, candidate.bytes)),
            print_all,
        );
    }

    if !report.secondary_files.is_empty() {
        let mut file_counts = BTreeMap::<&str, (usize, u64)>::new();
        for file in &report.secondary_files {
            let entry = file_counts.entry(&file.kind).or_default();
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(file.bytes);
        }
        println!("secondary generated files:");
        for (kind, (count, bytes)) in file_counts {
            println!("  {kind}: {count} | bytes: {}", format_bytes(Some(bytes)));
        }
        print_bounded_paths(
            "secondary files",
            report
                .secondary_files
                .iter()
                .map(|candidate| (&candidate.path, Some(candidate.bytes))),
            print_all,
        );
    }

    if !report.outside_targets.is_empty() {
        println!("configured targets outside root (report-only):");
        for target in &report.outside_targets {
            println!(
                "  {} | source: {} | manifest: {}",
                target.path.display(),
                target.source,
                target
                    .manifest
                    .as_deref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
        }
    }
}

fn print_bounded_paths<'a, I>(label: &str, entries: I, print_all: bool)
where
    I: IntoIterator<Item = (&'a PathBuf, Option<u64>)>,
{
    let mut entries = entries.into_iter().collect::<Vec<_>>();
    entries.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    let limit = if print_all {
        entries.len()
    } else {
        entries.len().min(20)
    };
    for (path, bytes) in entries.iter().take(limit) {
        println!(
            "  {label}: {} | bytes: {}",
            path.display(),
            format_bytes(*bytes)
        );
    }
    if entries.len() > limit {
        println!(
            "  ... {} more; use --all to print them",
            entries.len() - limit
        );
    }
}

fn format_bytes(bytes: Option<u64>) -> String {
    let Some(bytes) = bytes else {
        return "not-measured".to_string();
    };
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn print_json(report: &Report) {
    println!("{{");
    println!(
        "  \"root\": {},",
        json_string(&report.root.display().to_string())
    );
    println!(
        "  \"mode\": {},",
        json_string(match report.mode {
            Mode::DryRun => "dry-run",
            Mode::Clean => "clean",
        })
    );
    println!("  \"jobs\": {},", report.jobs);
    println!("  \"measured\": {},", report.measured);
    println!("  \"reclaimed_bytes\": {},", report.reclaimed_bytes);
    println!("  \"skipped_symlinks\": {},", report.skipped_symlinks);
    println!(
        "  \"removed_profiling_files\": {},",
        report.removed_profiling_files
    );
    println!("  \"removed_log_files\": {},", report.removed_log_files);
    println!(
        "  \"skipped_tracked_files\": {},",
        report.skipped_tracked_files
    );
    print_json_targets(&report.targets);
    print_json_secondary_directories(&report.secondary_directories);
    print_json_secondary_files(&report.secondary_files);
    print_json_outside_targets(&report.outside_targets);
    print_json_errors(&report.errors);
    println!("}}");
}

fn print_json_targets(targets: &[TargetReport]) {
    println!("  \"targets\": [");
    for (index, target) in targets.iter().enumerate() {
        let comma = if index + 1 == targets.len() { "" } else { "," };
        println!(
            "    {{\"path\":{},\"manifest\":{},\"kind\":{},\"protected\":{},\"before_bytes\":{},\"after_bytes\":{},\"status\":{}}}{}",
            json_string(&target.path.display().to_string()),
            json_option_path(target.manifest.as_deref()),
            json_string(&target.kind),
            target.protected,
            json_option_u64(target.before_bytes),
            json_option_u64(target.after_bytes),
            json_string(&target.status),
            comma
        );
    }
    println!("  ],");
}

fn print_json_secondary_directories(directories: &[SecondaryDirectory]) {
    println!("  \"secondary_directories\": [");
    for (index, directory) in directories.iter().enumerate() {
        let comma = if index + 1 == directories.len() {
            ""
        } else {
            ","
        };
        println!(
            "    {{\"path\":{},\"kind\":{},\"bytes\":{}}}{}",
            json_string(&directory.path.display().to_string()),
            json_string(&directory.kind),
            json_option_u64(directory.bytes),
            comma
        );
    }
    println!("  ],");
}

fn print_json_secondary_files(files: &[SecondaryFile]) {
    println!("  \"secondary_files\": [");
    for (index, file) in files.iter().enumerate() {
        let comma = if index + 1 == files.len() { "" } else { "," };
        println!(
            "    {{\"path\":{},\"kind\":{},\"bytes\":{}}}{}",
            json_string(&file.path.display().to_string()),
            json_string(&file.kind),
            file.bytes,
            comma
        );
    }
    println!("  ],");
}

fn print_json_outside_targets(targets: &[OutsideTarget]) {
    println!("  \"outside_targets\": [");
    for (index, target) in targets.iter().enumerate() {
        let comma = if index + 1 == targets.len() { "" } else { "," };
        println!(
            "    {{\"path\":{},\"manifest\":{},\"source\":{}}}{}",
            json_string(&target.path.display().to_string()),
            json_option_path(target.manifest.as_deref()),
            json_string(&target.source),
            comma
        );
    }
    println!("  ],");
}

fn print_json_errors(errors: &[String]) {
    println!("  \"errors\": [");
    for (index, error) in errors.iter().enumerate() {
        let comma = if index + 1 == errors.len() { "" } else { "," };
        println!("    {}{}", json_string(error), comma);
    }
    println!("  ]");
}

fn json_option_path(path: Option<&Path>) -> String {
    path.map(|path| json_string(&path.display().to_string()))
        .unwrap_or_else(|| "null".to_string())
}

fn json_option_u64(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn json_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => {
                escaped.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => escaped.push(character),
        }
    }
    escaped.push('"');
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "rust-artifact-cleaner-test-{}-{timestamp}-{sequence}",
                process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, contents).expect("write fixture");
    }

    #[test]
    fn parses_modes_and_enables_all_cleanups_under_clean() {
        let options = parse_options([
            "tool".to_string(),
            "/tmp".to_string(),
            "--clean".to_string(),
            "--jobs".to_string(),
            "3".to_string(),
        ])
        .expect("parse options");
        let ParseResult::Options(options) = options else {
            panic!("expected options");
        };
        assert_eq!(options.mode, Mode::Clean);
        assert!(options.clean_orphans);
        assert!(options.clean_profiling);
        assert!(options.clean_logs);
        assert_eq!(options.jobs, 3);

        let options = parse_options(["tool".to_string(), "--measure".to_string()])
            .expect("measure implies secondary scan");
        let ParseResult::Options(options) = options else {
            panic!("expected options");
        };
        assert!(options.secondary);

        let error = parse_options(["tool".to_string(), "--jobs".to_string(), "0".to_string()])
            .expect_err("zero workers must fail");
        assert!(error.contains("positive integer"));
    }

    #[test]
    fn discovers_rust_targets_and_skips_git_metadata() {
        let fixture = TempDir::new();
        write_file(&fixture.path.join("crate/Cargo.toml"), b"[package]\n");
        write_file(&fixture.path.join("crate/target/.rustc_info.json"), b"rust");
        write_file(
            &fixture
                .path
                .join(".git/refs/tags/build/target/.rustc_info.json"),
            b"not scanned",
        );

        let discovery = discover(
            &fixture.path,
            None,
            true,
            &LogPolicy::default(),
            &CargoEnv::default(),
        )
        .expect("discover fixture");
        assert_eq!(discovery.manifests.len(), 1);
        assert_eq!(discovery.targets.len(), 1);
        assert_eq!(discovery.targets[0].kind, "cargo-target");
        assert_eq!(
            discovery.targets[0].manifest.as_deref(),
            Some(fixture.path.join("crate/Cargo.toml").as_path())
        );
    }

    #[test]
    fn excludes_source_module_named_target_even_with_marker_shaped_content() {
        let fixture = TempDir::new();
        write_file(&fixture.path.join("crate/Cargo.toml"), b"[package]\n");
        write_file(
            &fixture.path.join("crate/src/target/generated.rs"),
            b"pub const TARGET: &str = \"source\";\n",
        );
        write_file(
            &fixture.path.join("crate/src/target/debug/deps/module.rs"),
            b"pub const DEBUG: bool = true;\n",
        );

        let discovery = discover(
            &fixture.path,
            None,
            false,
            &LogPolicy::default(),
            &CargoEnv::default(),
        )
        .expect("discover fixture");
        assert!(discovery.targets.is_empty());
    }

    #[test]
    fn collapses_contained_targets_into_parent_cleanup() {
        let fixture = TempDir::new();
        let manifest = fixture.path.join("crate/Cargo.toml");
        let parent = fixture.path.join("crate/build");
        let child = parent.join("snapshot/target");
        write_file(&manifest, b"[package]\n");
        write_file(&parent.join(".rustc_info.json"), b"parent");
        write_file(&child.join(".rustc_info.json"), b"child");
        let mut report = Report {
            root: fixture.path.clone(),
            mode: Mode::Clean,
            jobs: 2,
            measured: true,
            targets: vec![
                TargetReport {
                    path: parent.clone(),
                    manifest: Some(manifest.clone()),
                    kind: "cargo-target".to_string(),
                    protected: false,
                    before_bytes: Some(2),
                    after_bytes: None,
                    status: "planned-cargo-clean".to_string(),
                },
                TargetReport {
                    path: child,
                    manifest: Some(manifest),
                    kind: "cargo-target".to_string(),
                    protected: false,
                    before_bytes: Some(1),
                    after_bytes: None,
                    status: "planned-cargo-clean".to_string(),
                },
            ],
            secondary_directories: Vec::new(),
            secondary_files: Vec::new(),
            outside_targets: Vec::new(),
            skipped_symlinks: 0,
            reclaimed_bytes: 0,
            removed_profiling_files: 0,
            removed_log_files: 0,
            skipped_tracked_files: 0,
            errors: Vec::new(),
        };

        let tasks = plan_cargo_clean_tasks(&mut report);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].path, parent);
        assert_eq!(tasks[0].covered_target_indices, vec![1]);
        assert_eq!(report.targets[1].status, "covered-by-parent-target");
    }

    #[test]
    fn executes_clean_tasks_in_parallel_and_sorts_results() {
        let tasks = (0..6)
            .map(|target_index| CleanTask {
                target_index,
                path: PathBuf::from(format!("target-{target_index}")),
                manifest: PathBuf::from(format!("crate-{target_index}/Cargo.toml")),
                before_bytes: Some(1),
                covered_target_indices: Vec::new(),
            })
            .collect::<Vec<_>>();
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);
        let first_wave = std::sync::Barrier::new(3);

        let (results, panicked_workers) =
            execute_clean_tasks(&tasks, 3, |task, _, task_number, _| {
                let active_now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(active_now, Ordering::SeqCst);
                if task_number <= 3 {
                    first_wave.wait();
                }
                thread::sleep(Duration::from_millis(25));
                active.fetch_sub(1, Ordering::SeqCst);
                CleanResult {
                    target_index: task.target_index,
                    after_bytes: Some(0),
                    reclaimed_bytes: 1,
                    status: "cleaned".to_string(),
                    errors: Vec::new(),
                }
            });

        assert_eq!(panicked_workers, 0);
        assert_eq!(max_active.load(Ordering::SeqCst), 3);
        assert_eq!(
            results
                .iter()
                .map(|result| result.target_index)
                .collect::<Vec<_>>(),
            (0..6).collect::<Vec<_>>()
        );
    }

    #[test]
    fn default_jobs_is_bounded() {
        assert!((1..=MAX_DEFAULT_JOBS).contains(&default_jobs()));
    }

    #[test]
    fn prefixes_each_streamed_output_line() {
        let mut output = Vec::new();
        forward_prefixed_output(&b"first\nsecond"[..], "[clean 1/2 worker 1]", |line| {
            output.extend_from_slice(line);
            Ok(())
        })
        .expect("forward output");

        assert_eq!(
            output,
            b"[clean 1/2 worker 1] first\n[clean 1/2 worker 1] second\n"
        );
    }

    #[test]
    fn reports_secondary_outputs_without_following_symlinks() {
        let fixture = TempDir::new();
        write_file(&fixture.path.join("crate/Cargo.toml"), b"[package]\n");
        write_file(&fixture.path.join("crate/run.profraw"), b"profile");
        write_file(&fixture.path.join("crate/lib.rmeta"), b"metadata");
        fs::create_dir_all(fixture.path.join("crate/.nextest")).expect("create nextest");

        let discovery = discover(
            &fixture.path,
            None,
            true,
            &LogPolicy::default(),
            &CargoEnv::default(),
        )
        .expect("discover fixture");
        assert_eq!(discovery.secondary_files.len(), 2);
        assert_eq!(discovery.secondary_directories.len(), 1);
        assert_eq!(discovery.secondary_directories[0].kind, "nextest-state");
    }

    #[test]
    fn configured_target_parser_only_reads_build_target_dir() {
        let contents = r#"
[build]
target-dir = "build/target"

[net]
target-dir = "not-a-build-target"
"#;
        assert_eq!(
            parse_configured_target_dirs(contents),
            vec!["build/target".to_string()]
        );
    }

    #[test]
    fn directory_size_ignores_symlinks() {
        let fixture = TempDir::new();
        write_file(&fixture.path.join("real/file"), b"1234");
        #[cfg(unix)]
        std::os::unix::fs::symlink(fixture.path.join("real"), fixture.path.join("link"))
            .expect("create symlink");
        let size = directory_size(&fixture.path).expect("measure fixture");
        assert_eq!(size, 4);
    }

    #[test]
    fn clean_logs_removes_log_files() {
        let fixture = TempDir::new();
        let log1 = fixture.path.join("service.log");
        let log2 = fixture.path.join("app.log.2026-05-01");
        write_file(&log1, b"log 1");
        write_file(&log2, b"log 2");

        let mut report = Report {
            root: fixture.path.clone(),
            mode: Mode::Clean,
            jobs: 1,
            measured: false,
            targets: Vec::new(),
            secondary_directories: Vec::new(),
            secondary_files: vec![
                SecondaryFile {
                    path: log1.clone(),
                    kind: "log-file".to_string(),
                    bytes: 5,
                },
                SecondaryFile {
                    path: log2.clone(),
                    kind: "log-file".to_string(),
                    bytes: 5,
                },
            ],
            outside_targets: Vec::new(),
            skipped_symlinks: 0,
            reclaimed_bytes: 0,
            removed_profiling_files: 0,
            removed_log_files: 0,
            skipped_tracked_files: 0,
            errors: Vec::new(),
        };

        remove_log_files(&mut report, &mut TrackedFiles::default());
        assert_eq!(report.removed_log_files, 2);
        assert_eq!(report.reclaimed_bytes, 10);
        assert!(!log1.exists());
        assert!(!log2.exists());
    }

    fn empty_clean_report(root: PathBuf, secondary_files: Vec<SecondaryFile>) -> Report {
        Report {
            root,
            mode: Mode::Clean,
            jobs: 1,
            measured: false,
            targets: Vec::new(),
            secondary_directories: Vec::new(),
            secondary_files,
            outside_targets: Vec::new(),
            skipped_symlinks: 0,
            reclaimed_bytes: 0,
            removed_profiling_files: 0,
            removed_log_files: 0,
            skipped_tracked_files: 0,
            errors: Vec::new(),
        }
    }

    fn secondary_file(path: &Path, kind: &str) -> SecondaryFile {
        SecondaryFile {
            path: path.to_path_buf(),
            kind: kind.to_string(),
            bytes: 4,
        }
    }

    fn git(repository: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn discovery_skips_logs_in_protected_locations() {
        let fixture = TempDir::new();
        let home = fixture.path.join("home");
        let disposable = fixture.path.join("app.log");
        write_file(&disposable, b"disposable");
        write_file(
            &home.join("Library/Containers/app/Data/Logs/app.log"),
            b"application data",
        );
        write_file(
            &fixture
                .path
                .join("go/pkg/mod/example.com/module@v1.0.0/testdata/fixture.out"),
            b"module cache",
        );
        write_file(
            &fixture
                .path
                .join(".copilot/session-state/session/files/evidence.log"),
            b"session evidence",
        );
        write_file(
            &fixture
                .path
                .join(".cache/uv/sdists-v10/index/pkg/fixture.log"),
            b"uv package cache",
        );
        let leveldb = fixture.path.join("app/Local Storage/leveldb");
        write_file(&leveldb.join("CURRENT"), b"MANIFEST-000001\n");
        write_file(&leveldb.join("MANIFEST-000001"), b"manifest");
        write_file(&leveldb.join("000003.log"), b"write-ahead log");
        let partition = fixture.path.join("kafka-data/broker-0/topic-0");
        write_file(&partition.join("00000000000000000000.log"), b"segment");
        write_file(&partition.join("00000000000000000000.index"), b"index");
        write_file(&partition.join("00000000000000000000.timeindex"), b"index");
        write_file(&partition.join("leader-epoch-checkpoint"), b"0\n");

        let policy = LogPolicy::from_home(Some(&home));
        let discovery = discover(&fixture.path, None, true, &policy, &CargoEnv::default())
            .expect("discover fixture");
        let logs = discovery
            .secondary_files
            .iter()
            .filter(|file| file.kind == "log-file")
            .map(|file| file.path.clone())
            .collect::<Vec<_>>();
        assert_eq!(logs, vec![disposable]);
    }

    #[test]
    fn file_cleanup_preserves_git_tracked_files() {
        let fixture = TempDir::new();
        let repository = fixture.path.join("repo");
        let tracked_log = repository.join("docs/evidence/base.log");
        let tracked_profile = repository.join("fixtures/sample.profraw");
        let untracked_log = repository.join("logs/run.log");
        let outside_log = fixture.path.join("outside.log");
        for path in [&tracked_log, &tracked_profile, &untracked_log, &outside_log] {
            write_file(path, b"data");
        }
        git(&repository, &["init", "--quiet"]);
        git(
            &repository,
            &[
                "add",
                "-f",
                "docs/evidence/base.log",
                "fixtures/sample.profraw",
            ],
        );

        let mut report = empty_clean_report(
            fixture.path.clone(),
            vec![
                secondary_file(&tracked_log, "log-file"),
                secondary_file(&tracked_profile, "profiling-output"),
                secondary_file(&untracked_log, "log-file"),
                secondary_file(&outside_log, "log-file"),
            ],
        );
        let mut tracked = TrackedFiles::default();
        remove_profiling_files(&mut report, &mut tracked);
        remove_log_files(&mut report, &mut tracked);

        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(tracked_log.exists());
        assert!(tracked_profile.exists());
        assert!(!untracked_log.exists());
        assert!(!outside_log.exists());
        assert_eq!(report.skipped_tracked_files, 2);
        assert_eq!(report.removed_log_files, 2);
        assert_eq!(report.removed_profiling_files, 0);
        assert_eq!(report.reclaimed_bytes, 8);
    }

    #[test]
    fn file_cleanup_keeps_files_when_git_cannot_list_tracked_files() {
        let fixture = TempDir::new();
        let repository = fixture.path.join("broken-worktree");
        write_file(&repository.join(".git"), b"gitdir: /nonexistent/worktree\n");
        let first = repository.join("first.log");
        let second = repository.join("nested/second.log");
        write_file(&first, b"data");
        write_file(&second, b"data");

        let mut report = empty_clean_report(
            fixture.path.clone(),
            vec![
                secondary_file(&first, "log-file"),
                secondary_file(&second, "log-file"),
            ],
        );
        remove_log_files(&mut report, &mut TrackedFiles::default());

        assert!(first.exists());
        assert!(second.exists());
        assert_eq!(report.skipped_tracked_files, 2);
        assert_eq!(report.removed_log_files, 0);
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(report.errors[0].contains("cannot list Git-tracked files"));
    }

    #[test]
    fn formats_json_strings_safely() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    const CARGO_CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n";

    #[test]
    fn discovers_split_build_dir_targets_custom_targets_and_protects_cargo_caches() {
        let fixture = TempDir::new();
        let root = &fixture.path;

        // Workspace target under build.build-dir: only CACHEDIR.TAG + debug/.cargo-lock
        write_file(&root.join("ws/Cargo.toml"), b"[package]\n");
        write_file(&root.join("ws/target/CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&root.join("ws/target/debug/.cargo-lock"), b"");
        write_file(&root.join("ws/target/debug/.cargo-artifact-lock"), b"");

        // Shared Cargo build-dir entry under .cargo/build/<2>/<14> with nested build/*/out
        let build_hash_dir = root.join(".cargo/build/05/09e18e5950be48");
        write_file(&build_hash_dir.join("CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&build_hash_dir.join("debug/.cargo-build-lock"), b"");
        write_file(&build_hash_dir.join("debug/build/serde/abc/out/gen.rs"), b"");
        write_file(&build_hash_dir.join("debug/build/serde/abc/out/x.log"), b"");

        // Custom-named Cargo target dir with no manifest (orphan) and one with manifest
        let orphan_custom = root.join("scratch/custom-target");
        write_file(&orphan_custom.join("CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&orphan_custom.join(".rustc_info.json"), b"{}");
        let ws_custom = root.join("ws/target-stable");
        write_file(&ws_custom.join("CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&ws_custom.join(".rustc_info.json"), b"{}");

        // Nested Cargo target inside a non-Rust target/ container (even when the nested
        // target itself contains debug/.cargo-lock, the outer container must stay non-rust-target)
        write_file(&root.join("ws/nested/Cargo.toml"), b"[package]\n");
        write_file(&root.join("ws/nested/target/README.txt"), b"fixtures");
        write_file(
            &root.join("ws/nested/target/caller-rustls/CACHEDIR.TAG"),
            CARGO_CACHEDIR_TAG,
        );
        write_file(
            &root.join("ws/nested/target/caller-rustls/debug/.cargo-lock"),
            b"",
        );

        // Non-Rust target (e.g. Go build) must remain report-only
        write_file(&root.join("go-proj/build/svc/target/bin/tool"), b"elf");

        // Cargo registry and git caches ALSO contain Cargo's CACHEDIR.TAG and must be protected
        write_file(&root.join(".cargo/registry/CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(
            &root.join(".cargo/registry/src/crate-1.0/fixture.profraw"),
            b"keep",
        );
        write_file(&root.join(".cargo/git/CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&root.join(".cargo/git/checkouts/repo/test.log"), b"keep");

        // Custom CARGO_HOME outside `.cargo` with registry/git CACHEDIR.TAG must also be protected
        write_file(&root.join("custom-home/registry/CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);
        write_file(&root.join("custom-home/registry/index/data"), b"keep");

        // Regular crate named `registry` with `src/` and `target/` must still be discovered
        write_file(&root.join("registry/Cargo.toml"), b"[package]\n");
        write_file(&root.join("registry/src/lib.rs"), b"");
        write_file(&root.join("registry/target/CACHEDIR.TAG"), CARGO_CACHEDIR_TAG);

        let discovery = discover(
            root,
            None,
            true,
            &LogPolicy::default(),
            &CargoEnv::default(),
        )
        .expect("discover fixture");

        let by_path: BTreeMap<PathBuf, &str> = discovery
            .targets
            .iter()
            .map(|target| (target.path.clone(), target.kind.as_str()))
            .collect();

        assert_eq!(by_path.get(&root.join("ws/target")), Some(&"cargo-target"));
        assert_eq!(by_path.get(&ws_custom), Some(&"cargo-target"));
        assert_eq!(
            by_path.get(&root.join("ws/nested/target")),
            Some(&"non-rust-target")
        );
        assert_eq!(
            by_path.get(&root.join("ws/nested/target/caller-rustls")),
            Some(&"cargo-target")
        );
        assert_eq!(
            by_path.get(&root.join("registry/target")),
            Some(&"cargo-target")
        );
        assert_eq!(by_path.get(&build_hash_dir), Some(&"orphan-rust-target"));
        assert_eq!(by_path.get(&orphan_custom), Some(&"orphan-rust-target"));
        assert_eq!(
            by_path.get(&root.join("go-proj/build/svc/target")),
            Some(&"non-rust-target")
        );
        assert!(!by_path.contains_key(&root.join(".cargo/registry")));
        assert!(!by_path.contains_key(&root.join(".cargo/git")));
        assert!(!by_path.contains_key(&root.join("custom-home/registry")));

        // Walking must prune build_hash_dir so nested build/*/out dirs and logs are not reported.
        assert!(
            !discovery
                .secondary_directories
                .iter()
                .any(|dir| dir.path.starts_with(&build_hash_dir)),
            "should not traverse inside Cargo build-dir: {:?}",
            discovery.secondary_directories
        );
        assert!(
            !discovery
                .secondary_files
                .iter()
                .any(|file| file.path.starts_with(root.join(".cargo/registry"))
                    || file.path.starts_with(root.join(".cargo/git"))
                    || file.path.starts_with(&build_hash_dir)),
            "should not collect secondary files from Cargo caches or build dirs"
        );
    }

    #[test]
    fn reports_external_templated_build_dir_once_in_outside_targets() {
        let fixture = TempDir::new();
        let cargo_home = fixture.path.join("cargo-home");
        let build_root = cargo_home.join("build");
        fs::create_dir_all(&build_root).expect("create build root");
        write_file(
            &cargo_home.join("config.toml"),
            b"[build]\nbuild-dir = \"{cargo-cache-home}/build/{workspace-path-hash}\"\n",
        );

        let dev = fixture.path.join("dev");
        write_file(&dev.join("ws1/Cargo.toml"), b"[package]\n");
        write_file(&dev.join("ws2/Cargo.toml"), b"[package]\n");

        let canonical_dev = fs::canonicalize(&dev).expect("canonical dev");
        let canonical_build_root = fs::canonicalize(&build_root).expect("canonical build root");
        let cargo_env = CargoEnv {
            cargo_home: Some(cargo_home.clone()),
            cargo_cache_home: Some(cargo_home),
            target_dir: None,
            build_dir: None,
        };
        let discovery = discover(
            &canonical_dev,
            None,
            false,
            &LogPolicy::default(),
            &cargo_env,
        )
        .expect("discover dev");

        assert_eq!(discovery.outside_targets.len(), 1);
        assert_eq!(discovery.outside_targets[0].path, canonical_build_root);
        assert!(discovery.outside_targets[0].source.ends_with(": build-dir"));
    }

    #[test]
    fn serializes_tasks_sharing_same_manifest() {
        let shared_manifest = PathBuf::from("ws/Cargo.toml");
        let tasks = vec![
            CleanTask {
                target_index: 0,
                path: PathBuf::from("ws/target-a"),
                manifest: shared_manifest.clone(),
                before_bytes: Some(1),
                covered_target_indices: Vec::new(),
            },
            CleanTask {
                target_index: 1,
                path: PathBuf::from("ws/target-b"),
                manifest: shared_manifest,
                before_bytes: Some(1),
                covered_target_indices: Vec::new(),
            },
        ];
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);

        let (results, panicked) = execute_clean_tasks(&tasks, 2, |task, _, _, _| {
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            max_active.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(30));
            active.fetch_sub(1, Ordering::SeqCst);
            CleanResult {
                target_index: task.target_index,
                after_bytes: Some(0),
                reclaimed_bytes: 1,
                status: "cleaned".to_string(),
                errors: Vec::new(),
            }
        });

        assert_eq!(panicked, 0);
        assert_eq!(results.len(), 2);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn orphan_cleanup_accounts_for_build_dir_already_deleted_by_cargo_clean() {
        let fixture = TempDir::new();
        let existing_orphan = fixture.path.join("orphan-still-here");
        write_file(&existing_orphan.join("file"), b"12345");
        let cleaned_by_cargo = fixture.path.join("build-dir-already-gone");

        let mut report = Report {
            root: fixture.path.clone(),
            mode: Mode::Clean,
            jobs: 2,
            measured: true,
            targets: vec![
                TargetReport {
                    path: cleaned_by_cargo,
                    manifest: None,
                    kind: "orphan-rust-target".to_string(),
                    protected: false,
                    before_bytes: Some(1000),
                    after_bytes: None,
                    status: "planned-orphan-clean".to_string(),
                },
                TargetReport {
                    path: existing_orphan.clone(),
                    manifest: None,
                    kind: "orphan-rust-target".to_string(),
                    protected: false,
                    before_bytes: Some(5),
                    after_bytes: None,
                    status: "planned-orphan-clean".to_string(),
                },
            ],
            secondary_directories: Vec::new(),
            secondary_files: Vec::new(),
            outside_targets: Vec::new(),
            skipped_symlinks: 0,
            reclaimed_bytes: 0,
            removed_profiling_files: 0,
            removed_log_files: 0,
            skipped_tracked_files: 0,
            errors: Vec::new(),
        };

        // Ensure plan_cargo_clean_tasks does not clobber orphan status to report-only.
        let _ = plan_cargo_clean_tasks(&mut report);
        assert_eq!(report.targets[0].status, "planned-orphan-clean");

        remove_orphan_targets(&mut report, 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.targets[0].status, "cleaned-by-cargo-clean");
        assert_eq!(report.targets[0].after_bytes, Some(0));
        assert_eq!(report.targets[1].status, "orphan-removed");
        assert_eq!(report.targets[1].after_bytes, Some(0));
        assert!(!existing_orphan.exists());
        assert_eq!(report.reclaimed_bytes, 1005);
    }

    #[test]
    fn parses_stale_and_throttle_options() {
        let parsed = parse_options([
            "tool".to_string(),
            "/tmp".to_string(),
            "--stale".to_string(),
            "--stale-days=45".to_string(),
            "--only".to_string(),
            "worktrees,docker,rustup".to_string(),
            "--clean".to_string(),
            "--throttle".to_string(),
        ])
        .expect("parse stale options");
        let ParseResult::Options(options) = parsed else {
            panic!("expected options");
        };
        assert!(options.throttle);
        let stale = options.stale.expect("stale options");
        assert!(stale.clean);
        assert_eq!(stale.stale_days, 45);
        assert_eq!(
            stale.buckets,
            vec![Bucket::Worktrees, Bucket::Docker, Bucket::Rustup]
        );

        // Default is unthrottled for interactive speed.
        let ParseResult::Options(default_opts) =
            parse_options(["tool".to_string(), "/tmp".to_string()]).expect("default opts")
        else {
            panic!("expected options");
        };
        assert!(!default_opts.throttle);

        // --stale and --usage are mutually exclusive.
        assert!(parse_options([
            "tool".to_string(),
            "--stale".to_string(),
            "--usage".to_string(),
        ])
        .is_err());
    }

    #[test]
    fn prune_policy_skips_home_library_and_caches_unless_root_is_inside() {
        let fixture = TempDir::new();
        let home = fixture.path.join("home");
        let library = home.join("Library");
        let uv_cache = home.join(".cache/uv");
        fs::create_dir_all(&library).unwrap();
        fs::create_dir_all(&uv_cache).unwrap();

        let log_policy = LogPolicy::from_home(Some(&home));
        let policy = PrunePolicy::for_scan(&home, Some(&home), &log_policy);
        assert!(policy.prunes(&library));
        assert!(policy.prunes(&uv_cache));
        assert!(policy.prunes(&home.join("go/pkg/mod")));
        assert!(!policy.prunes(&home.join(".copilot/session-state")));

        // Explicitly pointing root inside Library must not prune Library.
        let explicit = PrunePolicy::for_scan(&library, Some(&home), &log_policy);
        assert!(!explicit.prunes(&library));
    }

    #[test]
    fn parses_compact_and_keep_recent_options() {
        let ParseResult::Options(opts) = parse_options([
            "tool".to_string(),
            "/tmp".to_string(),
            "--compact".to_string(),
            "--keep-units=3".to_string(),
            "--keep-toolchains".to_string(),
            "0".to_string(),
            "--max-age=14".to_string(),
            "--max-size=8G".to_string(),
            "--clean".to_string(),
        ])
        .expect("parse compact options") else {
            panic!("expected options");
        };
        let compact = opts.compact.expect("compact options");
        assert!(compact.clean);
        assert_eq!(compact.keep_units, Some(3));
        assert_eq!(compact.keep_toolchains, None);
        assert_eq!(compact.max_age_days, Some(14));
        assert_eq!(compact.max_size_bytes, Some(8 * 1024 * 1024 * 1024));

        let ParseResult::Options(clean_opts) = parse_options([
            "tool".to_string(),
            "/tmp".to_string(),
            "--clean".to_string(),
            "--keep-recent=24h".to_string(),
        ])
        .expect("parse keep-recent") else {
            panic!("expected options");
        };
        assert_eq!(clean_opts.keep_recent, Some(Duration::from_secs(86_400)));

        // Mutual exclusions
        assert!(parse_options([
            "tool".to_string(),
            "--compact".to_string(),
            "--usage".to_string(),
        ])
        .is_err());
        assert!(parse_options([
            "tool".to_string(),
            "--compact".to_string(),
            "--stale".to_string(),
        ])
        .is_err());
        assert!(parse_options([
            "tool".to_string(),
            "--compact".to_string(),
            "--keep-recent=1d".to_string(),
        ])
        .is_err());
    }
}
