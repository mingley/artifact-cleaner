//! Parallel stale-artifact audit and selective pruning (`--stale`).
//!
//! Audits and optionally prunes stale developer artifacts (Git worktrees,
//! Copilot CLI session scratch `files/`, Docker when idle, older `rustup`
//! toolchains + `tmp`, and optional user-configured extra directories) while
//! leaving hot regenerable caches (`~/.cache/uv`, `~/.gradle/caches`,
//! `Mozilla.sccache`, `~/.shiv`, `go-build`, `python-cli-runner`, `bazel`,
//! `.cargo/{registry,git}`, Homebrew, pip, trivy, gh, copilot caches) and
//! SIP-protected macOS system directories untouched.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::listing::{Kind, Lister};
use crate::{format_bytes, json_string};

const SECONDS_PER_DAY: u64 = 86_400;
const MAX_GH_WORKERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bucket {
    Worktrees,
    CopilotFiles,
    Docker,
    Rustup,
    ExtraDirs,
}

impl Bucket {
    pub const ALL: &'static [Bucket] = &[
        Bucket::Worktrees,
        Bucket::CopilotFiles,
        Bucket::Docker,
        Bucket::Rustup,
        Bucket::ExtraDirs,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Bucket::Worktrees => "worktrees",
            Bucket::CopilotFiles => "copilot-files",
            Bucket::Docker => "docker",
            Bucket::Rustup => "rustup",
            Bucket::ExtraDirs => "extra-dirs",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "worktrees" | "worktree" => Ok(Bucket::Worktrees),
            "copilot-files" | "copilot" | "sessions" => Ok(Bucket::CopilotFiles),
            "docker" => Ok(Bucket::Docker),
            "rustup" | "toolchains" => Ok(Bucket::Rustup),
            "extra-dirs" | "extra" => Ok(Bucket::ExtraDirs),
            _ => Err(format!(
                "unknown --only bucket {value:?}; expected one of: worktrees, copilot-files, docker, rustup, extra-dirs"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaleOptions {
    pub stale_days: u64,
    pub buckets: Vec<Bucket>,
    pub extra_dirs: Vec<PathBuf>,
    pub skip_pr_check: bool,
    pub clean: bool,
}

impl Default for StaleOptions {
    fn default() -> Self {
        Self {
            stale_days: 30,
            buckets: Bucket::ALL.to_vec(),
            extra_dirs: Vec::new(),
            skip_pr_check: false,
            clean: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaleItem {
    pub label: String,
    pub path: Option<PathBuf>,
    pub reason: String,
    pub age_days: Option<u64>,
    pub before_bytes: Option<u64>,
    pub after_bytes: Option<u64>,
    pub status: String,
}

#[derive(Debug, Default)]
pub struct BucketReport {
    pub bucket: Option<Bucket>,
    pub candidates: Vec<StaleItem>,
    pub kept_counts: BTreeMap<String, usize>,
    pub kept_examples: Vec<String>,
    pub notes: Vec<String>,
    pub errors: Vec<String>,
    pub reclaimed_bytes: u64,
}

#[derive(Debug)]
struct StaleReport {
    root: PathBuf,
    mode: &'static str,
    stale_days: u64,
    elapsed_ms: u128,
    buckets: Vec<BucketReport>,
    total_candidate_bytes: u64,
    total_reclaimed_bytes: u64,
    errors: Vec<String>,
}

pub fn run(
    root: &Path,
    options: &StaleOptions,
    json: bool,
    threads: usize,
) -> Result<(), String> {
    let started = Instant::now();
    let threads = threads.max(1);
    let now = now_secs();
    let home = env::var_os("HOME").map(PathBuf::from);
    let dev_root = if root.join("dev").is_dir() {
        root.join("dev")
    } else {
        root.to_path_buf()
    };

    let bucket_list: Vec<Bucket> = {
        let mut seen = BTreeSet::new();
        options
            .buckets
            .iter()
            .copied()
            .filter(|bucket| seen.insert(*bucket))
            .collect()
    };

    eprintln!(
        "[stale] {} {} bucket(s) (threshold: {}d, threads: {threads})",
        if options.clean { "pruning" } else { "auditing" },
        bucket_list.len(),
        options.stale_days
    );

    let reports: Vec<BucketReport> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(bucket_list.len());
        for bucket in &bucket_list {
            let bucket = *bucket;
            let dev_root = &dev_root;
            let home = home.as_deref();
            handles.push(scope.spawn(move || {
                crate::throttle::background_current_thread();
                match bucket {
                    Bucket::Worktrees => run_worktrees(dev_root, options, now, threads),
                    Bucket::CopilotFiles => run_copilot_files(home, root, options, now, threads),
                    Bucket::Docker => run_docker(home, options),
                    Bucket::Rustup => run_rustup(home, options, now, threads),
                    Bucket::ExtraDirs => run_extra_dirs(&options.extra_dirs, options, now, threads),
                }
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("stale bucket worker panicked"))
            .collect()
    });

    let mut total_candidate_bytes = 0u64;
    let mut total_reclaimed_bytes = 0u64;
    let mut all_errors = Vec::new();
    for bucket_report in &reports {
        for item in &bucket_report.candidates {
            total_candidate_bytes = total_candidate_bytes.saturating_add(item.before_bytes.unwrap_or(0));
        }
        total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(bucket_report.reclaimed_bytes);
        all_errors.extend(bucket_report.errors.iter().cloned());
    }

    let report = StaleReport {
        root: root.to_path_buf(),
        mode: if options.clean { "stale-clean" } else { "stale-dry-run" },
        stale_days: options.stale_days,
        elapsed_ms: started.elapsed().as_millis(),
        buckets: reports,
        total_candidate_bytes,
        total_reclaimed_bytes,
        errors: all_errors,
    };

    if json {
        print_json(&report);
    } else {
        print_human(&report);
    }

    if !report.errors.is_empty() {
        return Err(format!(
            "{} error(s) occurred during stale cleanup; see the report above",
            report.errors.len()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared fast parallel helpers
// ---------------------------------------------------------------------------

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(unix)]
fn mtime_secs(metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.mtime().max(0) as u64
}

#[cfg(not(unix))]
fn mtime_secs(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
fn allocated_bytes_single_file(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path)
        .ok()
        .map(|meta| meta.blocks().saturating_mul(512))
}

#[cfg(not(unix))]
fn allocated_bytes_single_file(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path).ok().map(|meta| meta.len())
}

fn shallow_newest_mtime(dir: &Path) -> u64 {
    let mut newest = fs::symlink_metadata(dir)
        .ok()
        .map(|m| mtime_secs(&m))
        .unwrap_or(0);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                newest = newest.max(mtime_secs(&meta));
            }
        }
    }
    newest
}

fn age_days_of(mtime: u64, now: u64) -> u64 {
    now.saturating_sub(mtime) / SECONDS_PER_DAY
}

/// Fast apparent-size walk using `Lister::list_light` (`getattrlistbulk` on macOS).
fn measure_dir_light(root: &Path, lister: &mut Lister) -> u64 {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = lister.list_light(&dir, &mut |entry| match entry.kind {
            Kind::Symlink => {}
            Kind::Directory => stack.push(dir.join(entry.name)),
            Kind::File => total = total.saturating_add(entry.apparent_bytes),
        });
    }
    total
}

fn measure_paths_parallel(paths: &[PathBuf], threads: usize) -> Vec<u64> {
    if paths.is_empty() {
        return Vec::new();
    }
    let worker_count = threads.max(1).min(paths.len());
    let next = AtomicUsize::new(0);
    let results = Mutex::new(vec![0u64; paths.len()]);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next = &next;
            let results = &results;
            scope.spawn(move || {
                crate::throttle::background_current_thread();
                let mut lister = Lister::new(true, false);
                let mut local = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = paths.get(index) else {
                        break;
                    };
                    local.push((index, measure_dir_light(path, &mut lister)));
                }
                let mut guard = results.lock().expect("measure results poisoned");
                for (index, bytes) in local {
                    guard[index] = bytes;
                }
            });
        }
    });
    results.into_inner().expect("measure results poisoned")
}

// ---------------------------------------------------------------------------
// 1. Stale Git worktrees
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WorktreeInfo {
    path: PathBuf,
    parent_dir: PathBuf,
    label: String,
    branch: String,
    main_repo: PathBuf,
    gh_repo: Option<String>,
    age_days: u64,
    dirty: bool,
    untracked: bool,
    git_merged: bool,
    broken: bool,
}

fn parse_github_repo(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim();
    let idx = trimmed.find("github.com")?;
    let rest = &trimmed[idx + "github.com".len()..];
    let rest = rest.strip_prefix(':').or_else(|| rest.strip_prefix('/'))?;
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let rest = rest.trim_end_matches('/');
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty() || repo.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn run_git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn git_succeeds(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Reads a linked worktree's gitdir, main repo root, current branch, and
/// `origin` URL directly from `.git` metadata without spawning `git`.
fn read_worktree_git_meta(worktree: &Path) -> Option<(PathBuf, String, Option<String>)> {
    let dot_git = worktree.join(".git");
    let content = fs::read_to_string(&dot_git).ok()?;
    let gitdir_raw = content.trim().strip_prefix("gitdir:")?.trim();
    let gitdir = if Path::new(gitdir_raw).is_absolute() {
        PathBuf::from(gitdir_raw)
    } else {
        worktree.join(gitdir_raw)
    };
    if !gitdir.is_dir() {
        return None;
    }
    let commondir_path = gitdir.join("commondir");
    let common_dir = if let Ok(rel) = fs::read_to_string(&commondir_path) {
        let rel = rel.trim();
        let p = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            gitdir.join(rel)
        };
        fs::canonicalize(&p).unwrap_or(p)
    } else {
        // Standard layout: <main>/.git/worktrees/<name>
        gitdir
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| gitdir.clone())
    };
    let main_repo = if common_dir.file_name().is_some_and(|n| n == ".git") {
        common_dir.parent().unwrap_or(&common_dir).to_path_buf()
    } else {
        common_dir.clone()
    };

    let head = fs::read_to_string(gitdir.join("HEAD")).ok()?;
    let head = head.trim();
    let branch = if let Some(symref) = head.strip_prefix("ref:") {
        let symref = symref.trim();
        symref
            .strip_prefix("refs/heads/")
            .unwrap_or(symref)
            .to_string()
    } else {
        "HEAD".to_string()
    };

    let gh_repo = parse_origin_from_git_config(&common_dir.join("config"))
        .and_then(|url| parse_github_repo(&url));
    Some((main_repo, branch, gh_repo))
}

fn parse_origin_from_git_config(config_path: &Path) -> Option<String> {
    let contents = fs::read_to_string(config_path).ok()?;
    let mut in_origin = false;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_origin = trimmed == "[remote \"origin\"]";
            continue;
        }
        if !in_origin {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            if key.trim().eq_ignore_ascii_case("url") {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn inspect_worktree(
    path: PathBuf,
    parent_dir: PathBuf,
    now: u64,
    stale_days: u64,
    skip_pr_check: bool,
) -> WorktreeInfo {
    let parent_name = parent_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let label = format!("{parent_name}/{name}");
    let age_days = age_days_of(shallow_newest_mtime(&path), now);

    // Pure-Rust metadata read (0 subprocesses); falls back to git for non-worktree layouts.
    let (main_repo, branch, gh_repo_opt) = match read_worktree_git_meta(&path) {
        Some(meta) => meta,
        None => {
            let Some(rev_out) =
                run_git_stdout(&path, &["rev-parse", "--abbrev-ref", "HEAD", "--git-common-dir"])
            else {
                return WorktreeInfo {
                    path,
                    parent_dir,
                    label,
                    branch: String::new(),
                    main_repo: PathBuf::new(),
                    gh_repo: None,
                    age_days,
                    dirty: false,
                    untracked: false,
                    git_merged: false,
                    broken: true,
                };
            };
            let mut lines = rev_out.lines();
            let br = lines.next().unwrap_or_default().to_string();
            let common_raw = lines.next().unwrap_or_default();
            let common_path = if Path::new(common_raw).is_absolute() {
                PathBuf::from(common_raw)
            } else {
                path.join(common_raw)
            };
            let common_dir = fs::canonicalize(&common_path).unwrap_or(common_path);
            let main_repo = if common_dir.file_name().is_some_and(|n| n == ".git") {
                common_dir.parent().unwrap_or(&common_dir).to_path_buf()
            } else {
                common_dir
            };
            let gh = if age_days >= stale_days && !skip_pr_check {
                run_git_stdout(&path, &["remote", "get-url", "origin"])
                    .and_then(|url| parse_github_repo(&url))
            } else {
                None
            };
            (main_repo, br, gh)
        }
    };

    // Single fast commit-graph check across all 4 base refs (replaces 4 merge-base forks).
    let Some(merged_refs) = run_git_stdout(
        &path,
        &[
            "for-each-ref",
            "--contains",
            "HEAD",
            "--format=%(refname:short)",
            "refs/heads/main",
            "refs/heads/master",
            "refs/remotes/origin/main",
            "refs/remotes/origin/master",
        ],
    ) else {
        return WorktreeInfo {
            path,
            parent_dir,
            label,
            branch,
            main_repo,
            gh_repo: None,
            age_days,
            dirty: false,
            untracked: false,
            git_merged: false,
            broken: true,
        };
    };
    let git_merged = !merged_refs.is_empty();

    // Recent + unmerged worktrees are always kept; skip expensive `git status` on them!
    if !git_merged && age_days < stale_days {
        return WorktreeInfo {
            path,
            parent_dir,
            label,
            branch,
            main_repo,
            gh_repo: None,
            age_days,
            dirty: false,
            untracked: false,
            git_merged: false,
            broken: false,
        };
    }

    // Check working tree cleanliness only for merged or >=stale_days worktrees.
    let Some(status_out) = run_git_stdout(&path, &["status", "--porcelain=v1", "-unormal"]) else {
        return WorktreeInfo {
            path,
            parent_dir,
            label,
            branch,
            main_repo,
            gh_repo: None,
            age_days,
            dirty: false,
            untracked: false,
            git_merged,
            broken: true,
        };
    };
    let mut dirty = false;
    let mut untracked = false;
    for line in status_out.lines() {
        if line.starts_with("?? ") {
            untracked = true;
        } else if !line.is_empty() {
            dirty = true;
        }
    }

    WorktreeInfo {
        path,
        parent_dir,
        label,
        branch,
        main_repo,
        gh_repo: if !dirty && !untracked && !git_merged && !skip_pr_check {
            gh_repo_opt
        } else {
            None
        },
        age_days,
        dirty,
        untracked,
        git_merged,
        broken: false,
    }
}

/// Extracts balanced `{ ... }` objects inside `slice` that carry a `"state"` field.
fn parse_pr_nodes(slice: &str) -> Vec<PrMatch> {
    let mut results = Vec::new();
    let bytes = slice.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{' {
            let start = index;
            let mut depth = 0usize;
            let mut in_string = false;
            let mut escaped = false;
            while index < bytes.len() {
                let byte = bytes[index];
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        in_string = false;
                    }
                } else if byte == b'"' {
                    in_string = true;
                } else if byte == b'{' {
                    depth += 1;
                } else if byte == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        let object = &slice[start..=index];
                        if let Some(state) = extract_json_string_field(object, "state") {
                            let number = extract_json_u64_field(object, "number");
                            results.push((state, number));
                        }
                        break;
                    }
                }
                index += 1;
            }
        }
        index += 1;
    }
    results
}

/// Finds the balanced `{ ... }` value for `"key": { ... }` within `json`.
fn extract_json_object_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut pos = 0;
    while let Some(found) = json[pos..].find(&needle) {
        let after_key = pos + found + needle.len();
        let rest = &json[after_key..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if after_ws.starts_with('{') {
                let offset = json.len() - after_ws.len();
                let mut idx = offset;
                let mut depth = 0usize;
                let mut in_string = false;
                let mut escaped = false;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if in_string {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_string = false;
                        }
                    } else if b == b'"' {
                        in_string = true;
                    } else if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            return Some(&json[offset..=idx]);
                        }
                    }
                    idx += 1;
                }
            }
        }
        pos = after_key;
    }
    None
}

fn extract_json_string_field(object: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = object.find(&needle)?;
    let rest = &object[pos + needle.len()..];
    let colon = rest.find(':')?;
    let mut chars = rest[colon + 1..].trim_start().chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut value = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            match ch {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                other => value.push(other),
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(value);
        } else {
            value.push(ch);
        }
    }
    None
}

fn extract_json_u64_field(object: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = object.find(&needle)?;
    let rest = &object[pos + needle.len()..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

type PrMatch = (String, Option<u64>);
type RepoPrMap = BTreeMap<(String, String), Vec<PrMatch>>;
type WorktreeRemovalItem = (WorktreeInfo, String, u64);

const GRAPHQL_MAX_REPOS_PER_BATCH: usize = 20;
const GRAPHQL_MAX_BRANCHES_PER_BATCH: usize = 40;

fn build_batched_pr_graphql(
    repo_branches: &[(String, Vec<String>)],
) -> (String, Vec<(String, String, String)>) {
    let mut query = String::from("query {\n");
    let mut alias_map = Vec::new();
    let mut branch_idx = 0usize;
    for (repo_idx, (repo, branches)) in repo_branches.iter().enumerate() {
        let Some((owner, name)) = repo.split_once('/') else {
            continue;
        };
        let valid_branches: Vec<&String> = branches.iter().filter(|b| b.as_str() != "HEAD").collect();
        if valid_branches.is_empty() {
            continue;
        }
        query.push_str(&format!(
            "  r{repo_idx}: repository(owner: {}, name: {}) {{\n",
            json_string(owner),
            json_string(name)
        ));
        for branch in valid_branches {
            let alias = format!("b{branch_idx}");
            branch_idx += 1;
            query.push_str(&format!(
                "    {alias}: pullRequests(headRefName: {}, first: 5, states: [OPEN, MERGED, CLOSED]) {{ nodes {{ number state }} }}\n",
                json_string(branch)
            ));
            alias_map.push((alias, repo.clone(), branch.clone()));
        }
        query.push_str("  }\n");
    }
    query.push('}');
    (query, alias_map)
}

fn parse_batched_pr_graphql_response(
    json: &str,
    alias_map: &[(String, String, String)],
) -> Option<RepoPrMap> {
    let data = extract_json_object_field(json, "data")?;
    let mut results: RepoPrMap = BTreeMap::new();
    for (alias, repo, branch) in alias_map {
        if let Some(branch_obj) = extract_json_object_field(data, alias) {
            let nodes = parse_pr_nodes(branch_obj);
            if !nodes.is_empty() {
                results.insert((repo.clone(), branch.clone()), nodes);
            }
        }
    }
    Some(results)
}

fn gh_query_prs_batched(
    repo_branches: &[(String, Vec<String>)],
    threads: usize,
) -> (RepoPrMap, Vec<String>) {
    // Partition into batches bounded by both repo count and branch count.
    let mut batches: Vec<Vec<(String, Vec<String>)>> = Vec::new();
    let mut current: Vec<(String, Vec<String>)> = Vec::new();
    let mut current_branches = 0usize;

    for (repo, branches) in repo_branches {
        let unique: Vec<String> = branches
            .iter()
            .filter(|b| b.as_str() != "HEAD")
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique.is_empty() {
            continue;
        }
        for chunk in unique.chunks(GRAPHQL_MAX_BRANCHES_PER_BATCH) {
            if !current.is_empty()
                && (current.len() >= GRAPHQL_MAX_REPOS_PER_BATCH
                    || current_branches + chunk.len() > GRAPHQL_MAX_BRANCHES_PER_BATCH)
            {
                batches.push(std::mem::take(&mut current));
                current_branches = 0;
            }
            current.push((repo.clone(), chunk.to_vec()));
            current_branches += chunk.len();
        }
    }
    if !current.is_empty() {
        batches.push(current);
    }
    if batches.is_empty() {
        return (BTreeMap::new(), Vec::new());
    }

    let worker_count = threads.clamp(1, MAX_GH_WORKERS).min(batches.len());
    let next = AtomicUsize::new(0);
    let merged: Mutex<RepoPrMap> = Mutex::new(BTreeMap::new());
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next = &next;
            let batches = &batches;
            let merged = &merged;
            let errors = &errors;
            scope.spawn(move || loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(batch) = batches.get(idx) else {
                    break;
                };
                let (query, alias_map) = build_batched_pr_graphql(batch);
                if alias_map.is_empty() {
                    continue;
                }
                let output = Command::new("gh")
                    .args(["api", "graphql", "-f", &format!("query={query}")])
                    .stdin(Stdio::null())
                    .output();
                match output {
                    Ok(out) => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        if let Some(parsed) = parse_batched_pr_graphql_response(&stdout, &alias_map) {
                            merged.lock().expect("gh merged lock poisoned").extend(parsed);
                        } else if !out.status.success() {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            errors
                                .lock()
                                .expect("gh error lock poisoned")
                                .push(format!("gh api graphql batch failed: {stderr}"));
                        }
                    }
                    Err(err) => {
                        errors
                            .lock()
                            .expect("gh error lock poisoned")
                            .push(format!("cannot run gh api graphql: {err}"));
                    }
                }
            });
        }
    });

    (
        merged.into_inner().expect("gh merged lock poisoned"),
        errors.into_inner().expect("gh error lock poisoned"),
    )
}

fn run_worktrees(
    dev_root: &Path,
    options: &StaleOptions,
    now: u64,
    threads: usize,
) -> BucketReport {
    let mut report = BucketReport {
        bucket: Some(Bucket::Worktrees),
        ..BucketReport::default()
    };

    let Ok(dev_entries) = fs::read_dir(dev_root) else {
        return report;
    };

    let mut worktree_paths: Vec<(PathBuf, PathBuf)> = Vec::new();
    for entry in dev_entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !(name_str.ends_with(".worktrees") || name_str.ends_with("-worktrees")) {
            continue;
        }
        let parent_dir = entry.path();
        if let Ok(children) = fs::read_dir(&parent_dir) {
            for child in children.flatten() {
                if child.file_type().is_ok_and(|ft| ft.is_dir()) {
                    worktree_paths.push((child.path(), parent_dir.clone()));
                }
            }
        }
    }

    if worktree_paths.is_empty() {
        return report;
    }

    // Parallel git inspection across all discovered worktrees.
    let worker_count = threads.max(1).min(worktree_paths.len());
    let next = AtomicUsize::new(0);
    let inspected: Mutex<Vec<WorktreeInfo>> = Mutex::new(Vec::with_capacity(worktree_paths.len()));
    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next = &next;
            let inspected = &inspected;
            let worktree_paths = &worktree_paths;
            scope.spawn(move || {
                crate::throttle::background_current_thread();
                let mut local = Vec::new();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some((wt_path, parent_dir)) = worktree_paths.get(idx) else {
                        break;
                    };
                    local.push(inspect_worktree(
                        wt_path.clone(),
                        parent_dir.clone(),
                        now,
                        options.stale_days,
                        options.skip_pr_check,
                    ));
                }
                inspected.lock().expect("worktree lock poisoned").extend(local);
            });
        }
    });
    let mut infos = inspected.into_inner().expect("worktree lock poisoned");
    infos.sort_by(|a, b| a.path.cmp(&b.path));

    let mut prune_candidates: Vec<(WorktreeInfo, String)> = Vec::new();
    let mut pr_check_needed: Vec<WorktreeInfo> = Vec::new();

    for info in infos {
        if info.broken {
            *report.kept_counts.entry("broken".to_string()).or_default() += 1;
        } else if info.dirty {
            *report.kept_counts.entry("dirty".to_string()).or_default() += 1;
        } else if info.untracked {
            *report
                .kept_counts
                .entry("untracked".to_string())
                .or_default() += 1;
        } else if info.git_merged {
            prune_candidates.push((info, "git-merged".to_string()));
        } else if info.age_days >= options.stale_days {
            if options.skip_pr_check {
                *report
                    .kept_counts
                    .entry("unverified-pr-skipped".to_string())
                    .or_default() += 1;
            } else {
                pr_check_needed.push(info);
            }
        } else {
            *report.kept_counts.entry("recent".to_string()).or_default() += 1;
        }
    }

    // Batched GraphQL GitHub PR verification for clean >stale_days worktrees.
    if !pr_check_needed.is_empty() {
        let mut by_repo: BTreeMap<String, Vec<WorktreeInfo>> = BTreeMap::new();
        for info in pr_check_needed {
            if let Some(repo) = info.gh_repo.clone() {
                by_repo.entry(repo).or_default().push(info);
            } else {
                *report
                    .kept_counts
                    .entry("non-github-remote".to_string())
                    .or_default() += 1;
            }
        }
        let repo_branches: Vec<(String, Vec<String>)> = by_repo
            .iter()
            .map(|(repo, items)| {
                (
                    repo.clone(),
                    items.iter().map(|i| i.branch.clone()).collect(),
                )
            })
            .collect();
        let (pr_map, gh_errors) = gh_query_prs_batched(&repo_branches, threads);
        report.errors.extend(gh_errors);
        for (repo, items) in by_repo {
            for info in items {
                let matches = pr_map.get(&(repo.clone(), info.branch.clone()));
                match matches {
                    Some(prs) if !prs.is_empty() => {
                        let has_open = prs.iter().any(|(state, _)| state == "OPEN");
                        let all_done = prs
                            .iter()
                            .all(|(state, _)| state == "MERGED" || state == "CLOSED");
                        if has_open {
                            *report.kept_counts.entry("open-pr".to_string()).or_default() += 1;
                            let nums: Vec<String> = prs
                                .iter()
                                .filter_map(|(_, n)| n.map(|v| format!("#{v}")))
                                .collect();
                            report.kept_examples.push(format!(
                                "{} (open PR {} {})",
                                info.label,
                                repo,
                                nums.join(",")
                            ));
                        } else if all_done {
                            let state_label = if prs.iter().any(|(s, _)| s == "MERGED") {
                                "pr-merged"
                            } else {
                                "pr-closed"
                            };
                            prune_candidates.push((info, state_label.to_string()));
                        } else {
                            *report.kept_counts.entry("other-pr".to_string()).or_default() += 1;
                        }
                    }
                    _ => {
                        *report.kept_counts.entry("no-pr".to_string()).or_default() += 1;
                    }
                }
            }
        }
    }

    prune_candidates.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    let paths: Vec<PathBuf> = prune_candidates.iter().map(|(i, _)| i.path.clone()).collect();
    let sizes = measure_paths_parallel(&paths, threads);

    if !options.clean {
        for ((info, reason), bytes) in prune_candidates.into_iter().zip(sizes) {
            report.candidates.push(StaleItem {
                label: info.label,
                path: Some(info.path),
                reason,
                age_days: Some(info.age_days),
                before_bytes: Some(bytes),
                after_bytes: None,
                status: "planned".to_string(),
            });
        }
        return report;
    }

    // Group removals by main_repo so git worktree metadata locks never contend,
    // while removing across distinct repos concurrently.
    let mut by_main: BTreeMap<PathBuf, Vec<WorktreeRemovalItem>> = BTreeMap::new();
    let mut parent_dirs = BTreeSet::new();
    for ((info, reason), bytes) in prune_candidates.into_iter().zip(sizes) {
        parent_dirs.insert(info.parent_dir.clone());
        by_main
            .entry(info.main_repo.clone())
            .or_default()
            .push((info, reason, bytes));
    }
    let repo_batches: Vec<(PathBuf, Vec<WorktreeRemovalItem>)> = by_main.into_iter().collect();
    let rm_workers = threads.max(1).min(repo_batches.len().max(1));
    let next_batch = AtomicUsize::new(0);
    let out_items: Mutex<Vec<StaleItem>> = Mutex::new(Vec::new());
    let out_errors: Mutex<Vec<String>> = Mutex::new(Vec::new());

    thread::scope(|scope| {
        for _ in 0..rm_workers {
            let next_batch = &next_batch;
            let repo_batches = &repo_batches;
            let out_items = &out_items;
            let out_errors = &out_errors;
            scope.spawn(move || {
                crate::throttle::background_current_thread();
                let mut local_items = Vec::new();
                let mut local_errors = Vec::new();
                loop {
                    let idx = next_batch.fetch_add(1, Ordering::Relaxed);
                    let Some((main_repo, batch)) = repo_batches.get(idx) else {
                        break;
                    };
                    for (info, reason, bytes) in batch {
                        let res = Command::new("git")
                            .arg("-C")
                            .arg(main_repo)
                            .args(["worktree", "remove"])
                            .arg(&info.path)
                            .env_remove("GIT_DIR")
                            .env_remove("GIT_WORK_TREE")
                            .env_remove("GIT_INDEX_FILE")
                            .stdin(Stdio::null())
                            .output();
                        match res {
                            Ok(output) if output.status.success() => {
                                local_items.push(StaleItem {
                                    label: info.label.clone(),
                                    path: Some(info.path.clone()),
                                    reason: reason.clone(),
                                    age_days: Some(info.age_days),
                                    before_bytes: Some(*bytes),
                                    after_bytes: Some(0),
                                    status: "removed".to_string(),
                                });
                            }
                            Ok(output) => {
                                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                                local_errors.push(format!(
                                    "git worktree remove failed for {}: {stderr}",
                                    info.path.display()
                                ));
                                local_items.push(StaleItem {
                                    label: info.label.clone(),
                                    path: Some(info.path.clone()),
                                    reason: reason.clone(),
                                    age_days: Some(info.age_days),
                                    before_bytes: Some(*bytes),
                                    after_bytes: None,
                                    status: "failed".to_string(),
                                });
                            }
                            Err(err) => {
                                local_errors.push(format!(
                                    "cannot run git worktree remove for {}: {err}",
                                    info.path.display()
                                ));
                                local_items.push(StaleItem {
                                    label: info.label.clone(),
                                    path: Some(info.path.clone()),
                                    reason: reason.clone(),
                                    age_days: Some(info.age_days),
                                    before_bytes: Some(*bytes),
                                    after_bytes: None,
                                    status: "failed".to_string(),
                                });
                            }
                        }
                    }
                    let _ = git_succeeds(main_repo, &["worktree", "prune"]);
                }
                out_items.lock().expect("items poisoned").extend(local_items);
                out_errors.lock().expect("errors poisoned").extend(local_errors);
            });
        }
    });

    let mut items = out_items.into_inner().expect("items poisoned");
    items.sort_by(|a, b| a.path.cmp(&b.path));
    for item in &items {
        if item.status == "removed" {
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .saturating_add(item.before_bytes.unwrap_or(0));
        }
    }
    report.candidates = items;
    report.errors.extend(out_errors.into_inner().expect("errors poisoned"));

    let mut empty_parents = 0usize;
    for parent in parent_dirs {
        if fs::remove_dir(&parent).is_ok() {
            empty_parents += 1;
        }
    }
    if empty_parents > 0 {
        report
            .notes
            .push(format!("removed {empty_parents} empty worktree parent dir(s)"));
    }
    report
}

// ---------------------------------------------------------------------------
// 2. Stale Copilot session `files/` scratch directories
// ---------------------------------------------------------------------------

fn run_copilot_files(
    home: Option<&Path>,
    root: &Path,
    options: &StaleOptions,
    now: u64,
    threads: usize,
) -> BucketReport {
    let base = if root.join(".copilot/session-state").is_dir() {
        root.join(".copilot/session-state")
    } else if let Some(home) = home {
        home.join(".copilot/session-state")
    } else {
        return BucketReport {
            bucket: Some(Bucket::CopilotFiles),
            ..BucketReport::default()
        };
    };
    run_copilot_files_at(&base, options, now, threads)
}

fn run_copilot_files_at(
    session_state_dir: &Path,
    options: &StaleOptions,
    now: u64,
    threads: usize,
) -> BucketReport {
    let mut report = BucketReport {
        bucket: Some(Bucket::CopilotFiles),
        ..BucketReport::default()
    };
    let Ok(entries) = fs::read_dir(session_state_dir) else {
        return report;
    };

    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let session_dir = entry.path();
        let files_dir = session_dir.join("files");
        if !files_dir.is_dir() {
            continue;
        }
        // Only consider non-empty files/ dirs.
        let is_non_empty = fs::read_dir(&files_dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some();
        if !is_non_empty {
            continue;
        }
        let events = session_dir.join("events.jsonl");
        let mtime = fs::symlink_metadata(&events)
            .or_else(|_| fs::symlink_metadata(&session_dir))
            .ok()
            .map(|m| mtime_secs(&m))
            .unwrap_or(0);
        let age = age_days_of(mtime, now);
        if age >= options.stale_days {
            let sid = entry.file_name().to_string_lossy().into_owned();
            candidates.push((sid, files_dir, age));
        } else {
            *report.kept_counts.entry("recent".to_string()).or_default() += 1;
        }
    }

    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    let paths: Vec<PathBuf> = candidates.iter().map(|(_, p, _)| p.clone()).collect();
    let sizes = measure_paths_parallel(&paths, threads);

    let items: Vec<(String, PathBuf, u64, u64)> = candidates
        .into_iter()
        .zip(sizes)
        .filter(|(_, bytes)| *bytes > 0)
        .map(|((sid, path, age), bytes)| (sid, path, age, bytes))
        .collect();

    if !options.clean {
        for (sid, path, age, bytes) in items {
            report.candidates.push(StaleItem {
                label: format!("{}/files", &sid[..sid.len().min(8)]),
                path: Some(path),
                reason: format!("session >{}d (preserves events.jsonl/session.db)", options.stale_days),
                age_days: Some(age),
                before_bytes: Some(bytes),
                after_bytes: None,
                status: "planned".to_string(),
            });
        }
        return report;
    }

    remove_dirs_parallel(
        items,
        format!("session >{}d", options.stale_days),
        threads,
        &mut report,
    );
    report
}

// ---------------------------------------------------------------------------
// 3. Docker (only when 0 active containers; prunes images + all volumes + build cache)
// ---------------------------------------------------------------------------

fn run_docker(home: Option<&Path>, options: &StaleOptions) -> BucketReport {
    let mut report = BucketReport {
        bucket: Some(Bucket::Docker),
        ..BucketReport::default()
    };

    let ps = match Command::new("docker")
        .args(["ps", "-q"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => output,
        Ok(_) | Err(_) => {
            report
                .notes
                .push("docker daemon unavailable or not running; skipped".to_string());
            return report;
        }
    };
    let active_containers = String::from_utf8_lossy(&ps.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    if active_containers > 0 {
        *report
            .kept_counts
            .entry("active-containers".to_string())
            .or_default() += active_containers;
        report.notes.push(format!(
            "skipped Docker prune because {active_containers} active container(s) are running"
        ));
        return report;
    }

    let docker_raw = home.map(|h| {
        h.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
    });
    let raw_before = docker_raw.as_deref().and_then(allocated_bytes_single_file);

    let df_output = Command::new("docker")
        .args(["system", "df", "--format", "{{.Type}}\t{{.TotalCount}}\t{{.Size}}\t{{.Reclaimable}}"])
        .stdin(Stdio::null())
        .output();

    let mut summary_parts = Vec::new();
    let mut any_objects = false;
    if let Ok(output) = df_output {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() >= 4 {
                    let count: usize = cols[1].trim().parse().unwrap_or(0);
                    if count > 0 {
                        any_objects = true;
                        summary_parts.push(format!("{}: {} ({})", cols[0].trim(), cols[2].trim(), cols[3].trim()));
                    }
                }
            }
        }
    }

    if !any_objects {
        report
            .notes
            .push("Docker has 0 images, 0 volumes, and 0 build cache objects".to_string());
        return report;
    }

    let reason = summary_parts.join("; ");
    if !options.clean {
        report.candidates.push(StaleItem {
            label: "docker (0 active containers)".to_string(),
            path: docker_raw.filter(|p| p.exists()),
            reason,
            age_days: None,
            before_bytes: raw_before,
            after_bytes: None,
            status: "planned".to_string(),
        });
        return report;
    }

    let mut failed = false;
    for args in [
        &["system", "prune", "-a", "--volumes", "-f"][..],
        &["volume", "prune", "-a", "-f"][..],
        &["builder", "prune", "-a", "-f"][..],
    ] {
        match Command::new("docker")
            .args(args)
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                failed = true;
                report.errors.push(format!(
                    "docker {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Err(err) => {
                failed = true;
                report
                    .errors
                    .push(format!("cannot run docker {}: {err}", args.join(" ")));
            }
        }
    }

    let raw_after = docker_raw.as_deref().and_then(allocated_bytes_single_file);
    let reclaimed = match (raw_before, raw_after) {
        (Some(before), Some(after)) => before.saturating_sub(after),
        _ => 0,
    };
    report.reclaimed_bytes = reclaimed;
    report.candidates.push(StaleItem {
        label: "docker (images + anonymous/named volumes + build cache)".to_string(),
        path: docker_raw.filter(|p| p.exists()),
        reason,
        age_days: None,
        before_bytes: raw_before,
        after_bytes: raw_after,
        status: if failed { "failed" } else { "pruned" }.to_string(),
    });
    report
}

// ---------------------------------------------------------------------------
// 4. Old rustup toolchains & stale ~/.rustup/tmp
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ToolchainVersion {
    major: u32,
    minor: u32,
    patch: u32,
}

fn parse_pinned_toolchain_version(name: &str) -> Option<ToolchainVersion> {
    let prefix = name.split('-').next()?;
    let mut parts = prefix.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(ToolchainVersion { major, minor, patch })
}

fn is_dated_nightly(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("nightly-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

/// Decides which installed toolchains to remove vs keep:
/// keeps `stable*`, unpinned `nightly-*`, the active default toolchain, and the
/// highest SemVer pinned toolchain.
pub(crate) fn select_stale_toolchains(
    installed: &[String],
    active_default: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let max_pinned = installed
        .iter()
        .filter_map(|name| parse_pinned_toolchain_version(name))
        .max();

    let mut remove = Vec::new();
    let mut keep = Vec::new();
    for name in installed {
        let is_active = active_default.is_some_and(|active| active == name || active.starts_with(&format!("{name} ")));
        let is_stable = name == "stable" || name.starts_with("stable-");
        let is_unpinned_nightly =
            (name == "nightly" || name.starts_with("nightly-")) && !is_dated_nightly(name);
        let is_latest_pinned = max_pinned.is_some() && parse_pinned_toolchain_version(name) == max_pinned;

        if is_active || is_stable || is_unpinned_nightly || is_latest_pinned {
            keep.push(name.clone());
        } else {
            remove.push(name.clone());
        }
    }
    remove.sort();
    keep.sort();
    (remove, keep)
}

fn run_rustup(
    home: Option<&Path>,
    options: &StaleOptions,
    now: u64,
    threads: usize,
) -> BucketReport {
    let Some(rustup_home) = env::var_os("RUSTUP_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".rustup")))
    else {
        return BucketReport {
            bucket: Some(Bucket::Rustup),
            ..BucketReport::default()
        };
    };
    run_rustup_at(&rustup_home, options, now, threads, true)
}

fn run_rustup_at(
    rustup_home: &Path,
    options: &StaleOptions,
    now: u64,
    threads: usize,
    use_rustup_cli: bool,
) -> BucketReport {
    let mut report = BucketReport {
        bucket: Some(Bucket::Rustup),
        ..BucketReport::default()
    };

    let toolchains_dir = rustup_home.join("toolchains");
    let mut installed = Vec::new();
    if let Ok(entries) = fs::read_dir(&toolchains_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                installed.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }

    let active_default = if use_rustup_cli {
        Command::new("rustup")
            .args(["show", "active-toolchain"])
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let (stale_toolchains, kept_toolchains) =
        select_stale_toolchains(&installed, active_default.as_deref());
    if !kept_toolchains.is_empty() {
        *report.kept_counts.entry("active-toolchains".to_string()).or_default() +=
            kept_toolchains.len();
        report
            .notes
            .push(format!("keeping toolchains: {}", kept_toolchains.join(", ")));
    }

    // Stale (>1d) files/dirs in ~/.rustup/tmp
    let tmp_dir = rustup_home.join("tmp");
    let mut stale_tmp: Vec<(PathBuf, u64)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&tmp_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let age = fs::symlink_metadata(&path)
                .ok()
                .map(|m| age_days_of(mtime_secs(&m), now))
                .unwrap_or(0);
            if age >= 1 {
                stale_tmp.push((path, age));
            }
        }
    }

    let mut measure_list: Vec<PathBuf> = stale_toolchains
        .iter()
        .map(|tc| toolchains_dir.join(tc))
        .collect();
    let tc_count = measure_list.len();
    measure_list.extend(stale_tmp.iter().map(|(p, _)| p.clone()));
    let sizes = measure_paths_parallel(&measure_list, threads);

    let tc_sizes = &sizes[..tc_count];
    let tmp_sizes = &sizes[tc_count..];
    let tmp_total_bytes: u64 = tmp_sizes.iter().copied().sum();

    for (tc, &bytes) in stale_toolchains.iter().zip(tc_sizes.iter()) {
        let tc_path = toolchains_dir.join(tc);
        let age = fs::symlink_metadata(&tc_path)
            .ok()
            .map(|m| age_days_of(mtime_secs(&m), now));
        if !options.clean {
            report.candidates.push(StaleItem {
                label: tc.clone(),
                path: Some(tc_path),
                reason: "older pinned/dated toolchain".to_string(),
                age_days: age,
                before_bytes: Some(bytes),
                after_bytes: None,
                status: "planned".to_string(),
            });
            continue;
        }
        let removed = if use_rustup_cli {
            Command::new("rustup")
                .args(["toolchain", "uninstall", tc])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())
                .and_then(|o| {
                    if o.status.success() {
                        Ok(())
                    } else {
                        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
                    }
                })
        } else {
            fs::remove_dir_all(&tc_path).map_err(|e| e.to_string())
        };
        match removed {
            Ok(()) => {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                report.candidates.push(StaleItem {
                    label: tc.clone(),
                    path: Some(tc_path),
                    reason: "older pinned/dated toolchain".to_string(),
                    age_days: age,
                    before_bytes: Some(bytes),
                    after_bytes: Some(0),
                    status: "uninstalled".to_string(),
                });
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("cannot uninstall toolchain {tc}: {err}"));
                report.candidates.push(StaleItem {
                    label: tc.clone(),
                    path: Some(tc_path),
                    reason: "older pinned/dated toolchain".to_string(),
                    age_days: age,
                    before_bytes: Some(bytes),
                    after_bytes: None,
                    status: "failed".to_string(),
                });
            }
        }
    }

    if !stale_tmp.is_empty() {
        let count = stale_tmp.len();
        if !options.clean {
            report.candidates.push(StaleItem {
                label: format!("rustup/tmp ({count} entries >1d)"),
                path: Some(tmp_dir),
                reason: "stale rustup temp files".to_string(),
                age_days: stale_tmp.iter().map(|(_, a)| *a).max(),
                before_bytes: Some(tmp_total_bytes),
                after_bytes: None,
                status: "planned".to_string(),
            });
        } else {
            let mut tmp_failed = 0usize;
            for (path, _) in &stale_tmp {
                let res = if path.is_dir() {
                    fs::remove_dir_all(path)
                } else {
                    fs::remove_file(path)
                };
                if let Err(err) = res {
                    if err.kind() != io::ErrorKind::NotFound {
                        tmp_failed += 1;
                        report
                            .errors
                            .push(format!("cannot remove {}: {err}", path.display()));
                    }
                }
            }
            if tmp_failed == 0 {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(tmp_total_bytes);
            }
            report.candidates.push(StaleItem {
                label: format!("rustup/tmp ({count} entries >1d)"),
                path: Some(tmp_dir),
                reason: "stale rustup temp files".to_string(),
                age_days: stale_tmp.iter().map(|(_, a)| *a).max(),
                before_bytes: Some(tmp_total_bytes),
                after_bytes: if tmp_failed == 0 { Some(0) } else { None },
                status: if tmp_failed == 0 { "removed" } else { "partial" }.to_string(),
            });
        }
    }

    report
}

// ---------------------------------------------------------------------------
// 5. Extra user-configured stale directories (--stale-dir / ARTIFACT_CLEANER_STALE_DIRS)
// ---------------------------------------------------------------------------

fn run_extra_dirs(
    extra_dirs: &[PathBuf],
    options: &StaleOptions,
    now: u64,
    threads: usize,
) -> BucketReport {
    let mut report = BucketReport {
        bucket: Some(Bucket::ExtraDirs),
        ..BucketReport::default()
    };
    if extra_dirs.is_empty() {
        return report;
    }

    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    for base in extra_dirs {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        let parent_label = base
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| base.display().to_string());
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let path = entry.path();
            let age = age_days_of(shallow_newest_mtime(&path), now);
            if age >= options.stale_days {
                let name = entry.file_name().to_string_lossy().into_owned();
                candidates.push((format!("{parent_label}/{name}"), path, age));
            } else {
                *report.kept_counts.entry("recent".to_string()).or_default() += 1;
            }
        }
    }

    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    let paths: Vec<PathBuf> = candidates.iter().map(|(_, p, _)| p.clone()).collect();
    let sizes = measure_paths_parallel(&paths, threads);
    let items: Vec<(String, PathBuf, u64, u64)> = candidates
        .into_iter()
        .zip(sizes)
        .map(|((name, path, age), bytes)| (name, path, age, bytes))
        .collect();

    if !options.clean {
        for (name, path, age, bytes) in items {
            report.candidates.push(StaleItem {
                label: name,
                path: Some(path),
                reason: format!("stale subdir >{}d", options.stale_days),
                age_days: Some(age),
                before_bytes: Some(bytes),
                after_bytes: None,
                status: "planned".to_string(),
            });
        }
        return report;
    }

    remove_dirs_parallel(
        items,
        format!("stale subdir >{}d", options.stale_days),
        threads,
        &mut report,
    );
    report
}

fn remove_dirs_parallel(
    items: Vec<(String, PathBuf, u64, u64)>,
    reason: String,
    threads: usize,
    report: &mut BucketReport,
) {
    if items.is_empty() {
        return;
    }
    let worker_count = threads.max(1).min(items.len());
    let next = AtomicUsize::new(0);
    let out_items: Mutex<Vec<StaleItem>> = Mutex::new(Vec::with_capacity(items.len()));
    let out_errors: Mutex<Vec<String>> = Mutex::new(Vec::new());

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next = &next;
            let items = &items;
            let reason = &reason;
            let out_items = &out_items;
            let out_errors = &out_errors;
            scope.spawn(move || {
                crate::throttle::background_current_thread();
                let mut local_items = Vec::new();
                let mut local_errors = Vec::new();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some((label, path, age, bytes)) = items.get(idx) else {
                        break;
                    };
                    match fs::remove_dir_all(path) {
                        Ok(()) => local_items.push(StaleItem {
                            label: label.clone(),
                            path: Some(path.clone()),
                            reason: reason.clone(),
                            age_days: Some(*age),
                            before_bytes: Some(*bytes),
                            after_bytes: Some(0),
                            status: "removed".to_string(),
                        }),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            local_items.push(StaleItem {
                                label: label.clone(),
                                path: Some(path.clone()),
                                reason: reason.clone(),
                                age_days: Some(*age),
                                before_bytes: Some(*bytes),
                                after_bytes: Some(0),
                                status: "removed".to_string(),
                            })
                        }
                        Err(err) => {
                            local_errors
                                .push(format!("cannot remove {}: {err}", path.display()));
                            local_items.push(StaleItem {
                                label: label.clone(),
                                path: Some(path.clone()),
                                reason: reason.clone(),
                                age_days: Some(*age),
                                before_bytes: Some(*bytes),
                                after_bytes: None,
                                status: "failed".to_string(),
                            });
                        }
                    }
                }
                out_items.lock().expect("items poisoned").extend(local_items);
                out_errors.lock().expect("errors poisoned").extend(local_errors);
            });
        }
    });

    let mut done = out_items.into_inner().expect("items poisoned");
    done.sort_by(|a, b| a.path.cmp(&b.path));
    for item in &done {
        if item.status == "removed" {
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .saturating_add(item.before_bytes.unwrap_or(0));
        }
    }
    report.candidates = done;
    report.errors.extend(out_errors.into_inner().expect("errors poisoned"));
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

fn print_human(report: &StaleReport) {
    println!("root: {}", report.root.display());
    println!("mode: {}", report.mode);
    println!("stale threshold: {}d", report.stale_days);
    println!("elapsed: {:.2}s", report.elapsed_ms as f64 / 1000.0);
    for bucket in &report.buckets {
        let name = bucket.bucket.map(Bucket::as_str).unwrap_or("unknown");
        let candidate_bytes: u64 = bucket
            .candidates
            .iter()
            .map(|c| c.before_bytes.unwrap_or(0))
            .sum();
        println!(
            "\n[{name}] candidates: {} ({}) | reclaimed: {}",
            bucket.candidates.len(),
            format_bytes(Some(candidate_bytes)),
            format_bytes(Some(bucket.reclaimed_bytes))
        );
        if !bucket.kept_counts.is_empty() {
            let kept: Vec<String> = bucket
                .kept_counts
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            println!("  kept: {}", kept.join(", "));
        }
        for ex in bucket.kept_examples.iter().take(5) {
            println!("  kept example: {ex}");
        }
        for note in &bucket.notes {
            println!("  note: {note}");
        }
        let mut sorted: Vec<&StaleItem> = bucket.candidates.iter().collect();
        sorted.sort_by(|a, b| {
            b.before_bytes
                .cmp(&a.before_bytes)
                .then_with(|| a.label.cmp(&b.label))
        });
        for item in sorted.iter().take(15) {
            let age = item
                .age_days
                .map(|d| format!("{d}d"))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "  [{}] {:>10}  {:>5}  {} ({})",
                item.status,
                format_bytes(item.before_bytes),
                age,
                item.label,
                item.reason
            );
        }
        if sorted.len() > 15 {
            println!("  ... {} more item(s)", sorted.len() - 15);
        }
    }
    println!(
        "\ntotal candidate bytes: {} ({} B)",
        format_bytes(Some(report.total_candidate_bytes)),
        report.total_candidate_bytes
    );
    if report.mode == "stale-clean" {
        println!(
            "total reclaimed bytes: {} ({} B)",
            format_bytes(Some(report.total_reclaimed_bytes)),
            report.total_reclaimed_bytes
        );
    }
    if !report.errors.is_empty() {
        println!("errors: {}", report.errors.len());
        for err in &report.errors {
            println!("  {err}");
        }
    }
}

fn print_json(report: &StaleReport) {
    println!("{{");
    println!("  \"root\": {},", json_string(&report.root.display().to_string()));
    println!("  \"mode\": {},", json_string(report.mode));
    println!("  \"stale_days\": {},", report.stale_days);
    println!("  \"elapsed_ms\": {},", report.elapsed_ms);
    println!("  \"total_candidate_bytes\": {},", report.total_candidate_bytes);
    println!("  \"total_reclaimed_bytes\": {},", report.total_reclaimed_bytes);
    println!("  \"buckets\": [");
    for (bi, bucket) in report.buckets.iter().enumerate() {
        let bcomma = if bi + 1 == report.buckets.len() { "" } else { "," };
        let bname = bucket.bucket.map(Bucket::as_str).unwrap_or("unknown");
        println!("    {{");
        println!("      \"bucket\": {},", json_string(bname));
        println!("      \"reclaimed_bytes\": {},", bucket.reclaimed_bytes);
        print!("      \"kept\": {{");
        for (ki, (k, v)) in bucket.kept_counts.iter().enumerate() {
            if ki > 0 {
                print!(", ");
            }
            print!("{}: {v}", json_string(k));
        }
        println!("}},");
        print!("      \"notes\": [");
        for (ni, note) in bucket.notes.iter().enumerate() {
            if ni > 0 {
                print!(", ");
            }
            print!("{}", json_string(note));
        }
        println!("],");
        println!("      \"items\": [");
        for (ii, item) in bucket.candidates.iter().enumerate() {
            let icomma = if ii + 1 == bucket.candidates.len() { "" } else { "," };
            let path_json = item
                .path
                .as_deref()
                .map(|p| json_string(&p.display().to_string()))
                .unwrap_or_else(|| "null".to_string());
            let age_json = item
                .age_days
                .map(|a| a.to_string())
                .unwrap_or_else(|| "null".to_string());
            let before_json = item
                .before_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "null".to_string());
            let after_json = item
                .after_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "null".to_string());
            println!(
                "        {{\"label\":{},\"path\":{},\"reason\":{},\"age_days\":{},\"before_bytes\":{},\"after_bytes\":{},\"status\":{}}}{}",
                json_string(&item.label),
                path_json,
                json_string(&item.reason),
                age_json,
                before_json,
                after_json,
                json_string(&item.status),
                icomma
            );
        }
        println!("      ]");
        println!("    }}{bcomma}");
    }
    println!("  ],");
    println!("  \"errors\": [");
    for (ei, err) in report.errors.iter().enumerate() {
        let ecomma = if ei + 1 == report.errors.len() { "" } else { "," };
        println!("    {}{}", json_string(err), ecomma);
    }
    println!("  ]");
    println!("}}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempTree(PathBuf);

    impl TempTree {
        fn new() -> Self {
            let path = env::temp_dir().join(format!(
                "rac-stale-{}-{}",
                std::process::id(),
                TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp tree");
            Self(path)
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn selects_older_pinned_and_dated_nightly_toolchains_only() {
        let installed: Vec<String> = [
            "stable-aarch64-apple-darwin",
            "nightly-aarch64-apple-darwin",
            "nightly-2023-12-28-aarch64-apple-darwin",
            "1.75-aarch64-apple-darwin",
            "1.99.1-aarch64-apple-darwin",
            "1.100.0-aarch64-apple-darwin",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let (remove, keep) =
            select_stale_toolchains(&installed, Some("stable-aarch64-apple-darwin"));
        assert_eq!(
            keep,
            vec![
                "1.100.0-aarch64-apple-darwin",
                "nightly-aarch64-apple-darwin",
                "stable-aarch64-apple-darwin",
            ]
        );
        assert_eq!(
            remove,
            vec![
                "1.75-aarch64-apple-darwin",
                "1.99.1-aarch64-apple-darwin",
                "nightly-2023-12-28-aarch64-apple-darwin",
            ]
        );
    }

    #[test]
    fn parses_github_remotes_and_batched_graphql_prs() {
        assert_eq!(
            parse_github_repo("git@github.com:example-org/example-repo.git"),
            Some("example-org/example-repo".to_string())
        );
        assert_eq!(
            parse_github_repo("https://github.com/org/repo"),
            Some("org/repo".to_string())
        );
        assert_eq!(parse_github_repo("https://example.com/a/b"), None);

        let batch = vec![
            (
                "org/repo-a".to_string(),
                vec!["user/merged".to_string(), "user/open".to_string()],
            ),
            ("org/repo-b".to_string(), vec!["user/none".to_string()]),
        ];
        let (query, aliases) = build_batched_pr_graphql(&batch);
        assert!(query.contains("r0: repository(owner: \"org\", name: \"repo-a\")"));
        assert!(query.contains("b0: pullRequests(headRefName: \"user/merged\""));
        assert_eq!(aliases.len(), 3);

        let response = r#"{
          "data": {
            "r0": {
              "b0": {"nodes": [{"number": 123, "state": "MERGED"}]},
              "b1": {"nodes": [{"number": 456, "state": "OPEN"}]}
            },
            "r1": {
              "b2": {"nodes": []}
            }
          }
        }"#;
        let parsed = parse_batched_pr_graphql_response(response, &aliases).expect("parse graphql");
        assert_eq!(
            parsed.get(&("org/repo-a".to_string(), "user/merged".to_string())),
            Some(&vec![("MERGED".to_string(), Some(123))])
        );
        assert_eq!(
            parsed.get(&("org/repo-a".to_string(), "user/open".to_string())),
            Some(&vec![("OPEN".to_string(), Some(456))])
        );
        assert!(!parsed.contains_key(&("org/repo-b".to_string(), "user/none".to_string())));
    }

    #[test]
    fn reads_worktree_git_metadata_without_spawning_git() {
        let tree = TempTree::new();
        let common = tree.0.join("repo/.git");
        let wt_gitdir = common.join("worktrees/feat");
        let wt_dir = tree.0.join("repo.worktrees/feat");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::create_dir_all(&wt_dir).unwrap();
        fs::write(
            common.join("config"),
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:org/repo.git\n",
        )
        .unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/user/test-branch\n").unwrap();
        fs::write(wt_dir.join(".git"), format!("gitdir: {}\n", wt_gitdir.display())).unwrap();

        let (main_repo, branch, gh_repo) =
            read_worktree_git_meta(&wt_dir).expect("read worktree git meta");
        assert_eq!(main_repo, fs::canonicalize(tree.0.join("repo")).unwrap());
        assert_eq!(branch, "user/test-branch");
        assert_eq!(gh_repo.as_deref(), Some("org/repo"));
    }

    #[test]
    fn copilot_files_clean_preserves_session_history_and_removes_only_files() {
        let tree = TempTree::new();
        let old_session = tree.0.join("aaaaaaaa-1111-2222-3333-444444444444");
        fs::create_dir_all(old_session.join("files/work")).unwrap();
        fs::write(old_session.join("files/work/blob.bin"), vec![1u8; 4096]).unwrap();
        fs::write(old_session.join("events.jsonl"), b"{\"event\":1}\n").unwrap();
        fs::write(old_session.join("session.db"), b"sqlite").unwrap();

        let now = now_secs() + 40 * SECONDS_PER_DAY;
        let options = StaleOptions {
            stale_days: 30,
            buckets: vec![Bucket::CopilotFiles],
            extra_dirs: Vec::new(),
            skip_pr_check: true,
            clean: true,
        };
        let report = run_copilot_files_at(&tree.0, &options, now, 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].status, "removed");
        assert_eq!(report.reclaimed_bytes, 4096);
        assert!(!old_session.join("files").exists());
        assert!(old_session.join("events.jsonl").exists());
        assert!(old_session.join("session.db").exists());
    }

    #[test]
    fn extra_dirs_prunes_stale_only() {
        let tree = TempTree::new();
        let app = tree.0.join("old-svc");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("app.jar"), vec![2u8; 2048]).unwrap();

        let now = now_secs() + 45 * SECONDS_PER_DAY;
        let options = StaleOptions {
            stale_days: 30,
            buckets: vec![Bucket::ExtraDirs],
            extra_dirs: vec![tree.0.clone()],
            skip_pr_check: true,
            clean: true,
        };
        let report = run_extra_dirs(&options.extra_dirs, &options, now, 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.reclaimed_bytes, 2048);
        assert!(!app.exists());
    }

    #[test]
    fn rustup_prunes_old_toolchains_and_tmp_files() {
        let tree = TempTree::new();
        fs::create_dir_all(tree.0.join("toolchains/stable-aarch64-apple-darwin")).unwrap();
        fs::create_dir_all(tree.0.join("toolchains/1.100.0-aarch64-apple-darwin")).unwrap();
        fs::create_dir_all(tree.0.join("toolchains/1.95.0-aarch64-apple-darwin")).unwrap();
        fs::write(
            tree.0.join("toolchains/1.95.0-aarch64-apple-darwin/bin"),
            vec![3u8; 1024],
        )
        .unwrap();
        fs::create_dir_all(tree.0.join("tmp")).unwrap();
        fs::write(tree.0.join("tmp/stale_file"), vec![4u8; 512]).unwrap();

        let now = now_secs() + 5 * SECONDS_PER_DAY;
        let options = StaleOptions {
            stale_days: 30,
            buckets: vec![Bucket::Rustup],
            extra_dirs: Vec::new(),
            skip_pr_check: true,
            clean: true,
        };
        let report = run_rustup_at(&tree.0, &options, now, 2, false);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.reclaimed_bytes, 1536);
        assert!(tree.0.join("toolchains/stable-aarch64-apple-darwin").exists());
        assert!(tree.0.join("toolchains/1.100.0-aarch64-apple-darwin").exists());
        assert!(!tree.0.join("toolchains/1.95.0-aarch64-apple-darwin").exists());
        assert!(!tree.0.join("tmp/stale_file").exists());
    }
}
