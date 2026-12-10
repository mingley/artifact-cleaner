//! Fast, read-only disk-usage ranking (`--usage` / `--top`).
//!
//! A pool of threads walks the tree once, recording per-directory direct
//! totals. A single reverse-id pass then rolls the totals up to every ancestor,
//! so any depth or ranking is answered without rescanning. Directory ids are
//! handed out by the parent before its children exist, so a child's id is
//! always greater than its parent's.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::listing::{device_of, directory_bytes, Kind, Lister};
use crate::{format_bytes, json_string};

const MAX_ERROR_MESSAGES: usize = 20;
const HARDLINK_SHARDS: usize = 64;
const NO_PARENT: usize = usize::MAX;
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone)]
pub struct UsageOptions {
    pub top: usize,
    pub all: bool,
    pub min_depth: usize,
    pub max_depth: Option<usize>,
    pub by_self: bool,
    pub files: bool,
    pub min_size: u64,
    pub older_than_days: Option<u64>,
    pub apparent: bool,
    pub portable: bool,
    pub cross_filesystems: bool,
}

impl Default for UsageOptions {
    fn default() -> Self {
        Self {
            top: 10,
            all: false,
            min_depth: 1,
            max_depth: None,
            by_self: false,
            files: false,
            min_size: 0,
            older_than_days: None,
            apparent: false,
            portable: false,
            cross_filesystems: false,
        }
    }
}

impl UsageOptions {
    /// Ranking by direct bytes looks at every depth; ranking by subtree total
    /// defaults to the immediate children of the root, like `du -d1`.
    fn effective_max_depth(&self) -> usize {
        self.max_depth
            .unwrap_or(if self.by_self { usize::MAX } else { 1 })
    }
}

/// Parses sizes such as `500M`, `1.5G`, `2GiB`, or a plain byte count.
pub fn parse_size(value: &str) -> Result<u64, String> {
    let invalid = || format!("invalid size {value:?}; expected e.g. 500M, 1.5G, or a byte count");
    let trimmed = value.trim();
    let split = trimmed
        .find(|character: char| !(character.is_ascii_digit() || character == '.'))
        .unwrap_or(trimmed.len());
    let (number, suffix) = trimmed.split_at(split);
    let number: f64 = number.parse().map_err(|_| invalid())?;
    let multiplier: f64 = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return Err(invalid()),
    };
    if !number.is_finite() {
        return Err(invalid());
    }
    Ok((number * multiplier) as u64)
}

/// Directory scanning scales well on modern SSDs up to ~12 concurrent kernel walks.
pub fn default_threads() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, 12)
}

struct Node {
    parent: usize,
    name: OsString,
    depth: usize,
    bytes: u64,
}

struct Task {
    id: usize,
    depth: usize,
    path: PathBuf,
}

struct Shared {
    queue: Mutex<Vec<Task>>,
    wakeup: Condvar,
    // Tasks created but not yet finished, wherever they currently live.
    pending: AtomicUsize,
    idle: AtomicUsize,
    next_id: AtomicUsize,
    seen_links: Vec<Mutex<HashSet<(u64, u64)>>>,
    root_device: u64,
    apparent: bool,
    portable: bool,
    cross_filesystems: bool,
    file_limit: usize,
}

/// Direct contents of one directory, excluding subdirectories.
struct Direct {
    id: usize,
    bytes: u64,
    files: u64,
    newest: u64,
}

#[derive(Default)]
struct Local {
    created: Vec<(usize, Node)>,
    direct: Vec<Direct>,
    files: BinaryHeap<Reverse<(u64, PathBuf, u64)>>,
    errors: Vec<String>,
    error_count: usize,
    skipped_symlinks: u64,
}

impl Local {
    fn record_error(&mut self, path: &Path, error: &std::io::Error) {
        self.error_count += 1;
        if self.errors.len() < MAX_ERROR_MESSAGES {
            self.errors
                .push(format!("cannot read {}: {error}", path.display()));
        }
    }
}

fn first_sighting(shared: &Shared, key: (u64, u64)) -> bool {
    let shard = (key.1 as usize) % HARDLINK_SHARDS;
    shared.seen_links[shard]
        .lock()
        .expect("hardlink set poisoned")
        .insert(key)
}

fn scan_directory(
    shared: &Shared,
    task: &Task,
    lister: &mut Lister,
    local: &mut Local,
) -> Vec<Task> {
    let mut children = Vec::new();
    let mut direct = Direct {
        id: task.id,
        bytes: 0,
        files: 0,
        newest: 0,
    };
    let listed = lister.list(&task.path, &mut |entry| match entry.kind {
        Kind::Symlink => local.skipped_symlinks += 1,
        Kind::Directory => {
            if !shared.cross_filesystems && entry.device != shared.root_device {
                return;
            }
            let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
            let depth = task.depth + 1;
            local.created.push((
                id,
                Node {
                    parent: task.id,
                    name: entry.name.to_os_string(),
                    depth,
                    bytes: entry.bytes,
                },
            ));
            children.push(Task {
                id,
                depth,
                path: task.path.join(entry.name),
            });
        }
        Kind::File => {
            if entry.links > 1 && !first_sighting(shared, (entry.device, entry.inode)) {
                return;
            }
            direct.bytes = direct.bytes.saturating_add(entry.bytes);
            direct.files += 1;
            direct.newest = direct.newest.max(entry.modified);

            if shared.file_limit > 0 {
                let qualifies = local.files.len() < shared.file_limit
                    || local
                        .files
                        .peek()
                        .is_some_and(|Reverse((smallest, _, _))| entry.bytes > *smallest);
                if qualifies {
                    local.files.push(Reverse((
                        entry.bytes,
                        task.path.join(entry.name),
                        entry.modified,
                    )));
                    if local.files.len() > shared.file_limit {
                        local.files.pop();
                    }
                }
            }
        }
    });
    match listed {
        Ok(skipped) => local.error_count += skipped as usize,
        Err(error) => local.record_error(&task.path, &error),
    }
    local.direct.push(direct);
    children
}

fn next_shared_task(shared: &Shared) -> Option<Task> {
    let mut queue = shared.queue.lock().expect("queue poisoned");
    loop {
        if let Some(task) = queue.pop() {
            return Some(task);
        }
        if shared.pending.load(Ordering::Acquire) == 0 {
            return None;
        }
        shared.idle.fetch_add(1, Ordering::AcqRel);
        queue = shared.wakeup.wait(queue).expect("queue poisoned");
        shared.idle.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Each worker explores depth-first from a private stack and only hands work to
/// the shared queue when another worker is idle, so the queue lock stays cold.
fn worker(shared: &Shared) -> Local {
    let mut local = Local::default();
    crate::throttle::background_current_thread();
    let mut lister = Lister::new(shared.apparent, shared.portable);
    let mut stack: Vec<Task> = Vec::new();
    loop {
        let task = match stack.pop() {
            Some(task) => task,
            None => match next_shared_task(shared) {
                Some(task) => task,
                None => break,
            },
        };

        let children = scan_directory(shared, &task, &mut lister, &mut local);
        shared.pending.fetch_add(children.len(), Ordering::AcqRel);
        stack.extend(children);

        if stack.len() > 1 && shared.idle.load(Ordering::Acquire) > 0 {
            let donated: Vec<Task> = stack.drain(..stack.len() / 2).collect();
            shared
                .queue
                .lock()
                .expect("queue poisoned")
                .extend(donated);
            shared.wakeup.notify_all();
        }
        if shared.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Take the lock so a worker between its check and its wait cannot miss this wakeup.
            drop(shared.queue.lock().expect("queue poisoned"));
            shared.wakeup.notify_all();
        }
    }
    local
}

pub struct Scan {
    root: PathBuf,
    nodes: Vec<Node>,
    total_bytes: Vec<u64>,
    total_files: Vec<u64>,
    total_dirs: Vec<u64>,
    direct_bytes: Vec<u64>,
    newest: Vec<u64>,
    files: Vec<(u64, PathBuf, u64)>,
    errors: Vec<String>,
    error_count: usize,
    skipped_symlinks: u64,
    elapsed: std::time::Duration,
    apparent: bool,
}

impl Scan {
    fn path_of(&self, mut id: usize) -> PathBuf {
        let mut names = Vec::new();
        while id != 0 {
            names.push(&self.nodes[id].name);
            id = self.nodes[id].parent;
        }
        let mut path = self.root.clone();
        for name in names.iter().rev() {
            path.push(name);
        }
        path
    }
}

pub fn scan(root: &Path, options: &UsageOptions, threads: usize) -> Result<Scan, String> {
    let started = Instant::now();
    let root_metadata = fs::symlink_metadata(root)
        .map_err(|error| format!("cannot read {}: {error}", root.display()))?;
    let file_limit = if options.files { options.top } else { 0 };
    let shared = Shared {
        queue: Mutex::new(vec![Task {
            id: 0,
            depth: 0,
            path: root.to_path_buf(),
        }]),
        wakeup: Condvar::new(),
        pending: AtomicUsize::new(1),
        idle: AtomicUsize::new(0),
        next_id: AtomicUsize::new(1),
        seen_links: (0..HARDLINK_SHARDS)
            .map(|_| Mutex::new(HashSet::new()))
            .collect(),
        root_device: device_of(&root_metadata),
        apparent: options.apparent,
        portable: options.portable,
        cross_filesystems: options.cross_filesystems,
        file_limit,
    };

    let locals: Vec<Local> = thread::scope(|scope| {
        let handles: Vec<_> = (0..threads.max(1))
            .map(|_| scope.spawn(|| worker(&shared)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("scan worker panicked"))
            .collect()
    });

    let count = shared.next_id.load(Ordering::Relaxed);
    let mut slots: Vec<Option<Node>> = (0..count).map(|_| None).collect();
    slots[0] = Some(Node {
        parent: NO_PARENT,
        name: OsString::new(),
        depth: 0,
        bytes: directory_bytes(&root_metadata, options.apparent),
    });
    let mut direct_bytes = vec![0u64; count];
    let mut total_files = vec![0u64; count];
    let mut newest = vec![0u64; count];
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut error_count = 0;
    let mut skipped_symlinks = 0;
    let mut deltas = Vec::new();
    for local in locals {
        for (id, node) in local.created {
            slots[id] = Some(node);
        }
        deltas.extend(local.direct);
        files.extend(local.files.into_iter().map(|Reverse(entry)| entry));
        error_count += local.error_count;
        skipped_symlinks += local.skipped_symlinks;
        for message in local.errors {
            if errors.len() < MAX_ERROR_MESSAGES {
                errors.push(message);
            }
        }
    }
    let nodes: Vec<Node> = slots
        .into_iter()
        .map(|slot| slot.expect("directory id without a record"))
        .collect();
    for delta in deltas {
        direct_bytes[delta.id] = delta.bytes.saturating_add(nodes[delta.id].bytes);
        total_files[delta.id] = delta.files;
        newest[delta.id] = delta.newest;
    }
    // Directories that could not be listed still own their own block usage.
    for (id, node) in nodes.iter().enumerate() {
        if direct_bytes[id] == 0 {
            direct_bytes[id] = node.bytes;
        }
    }

    let mut total_bytes = direct_bytes.clone();
    let mut total_dirs = vec![1u64; count];
    for id in (1..count).rev() {
        let parent = nodes[id].parent;
        total_bytes[parent] = total_bytes[parent].saturating_add(total_bytes[id]);
        total_files[parent] += total_files[id];
        total_dirs[parent] += total_dirs[id];
        newest[parent] = newest[parent].max(newest[id]);
    }

    files.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    files.truncate(file_limit);

    Ok(Scan {
        root: root.to_path_buf(),
        nodes,
        total_bytes,
        total_files,
        total_dirs,
        direct_bytes,
        newest,
        files,
        errors,
        error_count,
        skipped_symlinks,
        elapsed: started.elapsed(),
        apparent: options.apparent,
    })
}

struct Row {
    id: usize,
    path: PathBuf,
}

fn select(scan: &Scan, options: &UsageOptions, now: u64) -> Vec<Row> {
    let max_depth = options.effective_max_depth();
    let cutoff = options
        .older_than_days
        .map(|days| now.saturating_sub(days.saturating_mul(SECONDS_PER_DAY)));
    let metric = |id: usize| {
        if options.by_self {
            scan.direct_bytes[id]
        } else {
            scan.total_bytes[id]
        }
    };

    let mut ids: Vec<usize> = (0..scan.nodes.len())
        .filter(|&id| {
            let depth = scan.nodes[id].depth;
            depth >= options.min_depth
                && depth <= max_depth
                && metric(id) >= options.min_size
                && cutoff.is_none_or(|cutoff| scan.newest[id] <= cutoff)
        })
        .collect();
    ids.sort_by_key(|&id| Reverse(metric(id)));
    if !options.all {
        ids.truncate(options.top);
    }

    // Ties are ordered by path so repeated runs print identical output.
    let mut rows: Vec<Row> = ids
        .into_iter()
        .map(|id| Row {
            id,
            path: scan.path_of(id),
        })
        .collect();
    rows.sort_by(|left, right| {
        metric(right.id)
            .cmp(&metric(left.id))
            .then_with(|| left.path.cmp(&right.path))
    });
    rows
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub fn run(
    root: &Path,
    options: &UsageOptions,
    json: bool,
    threads: usize,
) -> Result<(), String> {
    eprintln!(
        "[usage] scanning {} with {threads} threads",
        root.display()
    );
    let scan = scan(root, options, threads)?;
    let now = now_secs();
    let rows = select(&scan, options, now);
    if json {
        print_json(&scan, options, &rows);
    } else {
        print_human(&scan, options, &rows, now);
    }
    Ok(())
}

fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut output = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, character) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            output.push(',');
        }
        output.push(character);
    }
    output
}

fn format_age(newest: u64, now: u64) -> String {
    if newest == 0 {
        return "-".to_string();
    }
    let seconds = now.saturating_sub(newest);
    match seconds {
        0..=3599 => format!("{}m ago", seconds / 60),
        3600..=86_399 => format!("{}h ago", seconds / 3600),
        _ if seconds < 30 * SECONDS_PER_DAY => format!("{}d ago", seconds / SECONDS_PER_DAY),
        _ if seconds < 365 * SECONDS_PER_DAY => {
            format!("{}mo ago", seconds / (30 * SECONDS_PER_DAY))
        }
        _ => format!("{}y ago", seconds / (365 * SECONDS_PER_DAY)),
    }
}

fn print_human(scan: &Scan, options: &UsageOptions, rows: &[Row], now: u64) {
    let total = scan.total_bytes[0];
    let basis = if scan.apparent { "apparent" } else { "on-disk" };
    let ranking = if options.by_self {
        "directories by direct file bytes"
    } else {
        "directories by subtree size"
    };
    println!(
        "{}: {} {basis}, {} files, {} dirs, scanned in {:.2}s",
        scan.root.display(),
        format_bytes(Some(total)),
        grouped(scan.total_files[0]),
        grouped(scan.total_dirs[0]),
        scan.elapsed.as_secs_f64()
    );
    println!(
        "Top {} (depth {}..{}):",
        ranking,
        options.min_depth,
        match options.effective_max_depth() {
            usize::MAX => "any".to_string(),
            depth => depth.to_string(),
        }
    );
    println!(
        "{:>10}  {:>6}  {:>11}  {:>9}  PATH",
        "SIZE", "%", "FILES", "MODIFIED"
    );
    for row in rows {
        let bytes = if options.by_self {
            scan.direct_bytes[row.id]
        } else {
            scan.total_bytes[row.id]
        };
        let percent = if total == 0 {
            0.0
        } else {
            bytes as f64 * 100.0 / total as f64
        };
        println!(
            "{:>10}  {:>5.1}%  {:>11}  {:>9}  {}",
            format_bytes(Some(bytes)),
            percent,
            grouped(scan.total_files[row.id]),
            format_age(scan.newest[row.id], now),
            row.path.display()
        );
    }
    if rows.is_empty() {
        println!("(no directories matched)");
    }
    if options.files {
        println!();
        println!("Largest files:");
        println!("{:>10}  {:>9}  PATH", "SIZE", "MODIFIED");
        for (bytes, path, modified) in &scan.files {
            println!(
                "{:>10}  {:>9}  {}",
                format_bytes(Some(*bytes)),
                format_age(*modified, now),
                path.display()
            );
        }
    }
    if scan.skipped_symlinks > 0 || scan.error_count > 0 {
        println!();
        println!(
            "skipped symlinks: {}; unreadable paths: {}",
            grouped(scan.skipped_symlinks),
            grouped(scan.error_count as u64)
        );
    }
}

fn json_epoch(value: u64) -> String {
    if value == 0 {
        "null".to_string()
    } else {
        value.to_string()
    }
}

fn print_json(scan: &Scan, options: &UsageOptions, rows: &[Row]) {
    let mut output = String::new();
    output.push_str("{\n");
    output.push_str(&format!(
        "  \"root\": {},\n  \"mode\": \"usage\",\n  \"basis\": \"{}\",\n  \"ranking\": \"{}\",\n",
        json_string(&scan.root.display().to_string()),
        if scan.apparent { "apparent" } else { "on-disk" },
        if options.by_self { "self" } else { "subtree" }
    ));
    output.push_str(&format!(
        "  \"total_bytes\": {},\n  \"total_files\": {},\n  \"total_dirs\": {},\n  \"skipped_symlinks\": {},\n  \"error_count\": {},\n  \"elapsed_ms\": {},\n",
        scan.total_bytes[0],
        scan.total_files[0],
        scan.total_dirs[0],
        scan.skipped_symlinks,
        scan.error_count,
        scan.elapsed.as_millis()
    ));
    output.push_str("  \"directories\": [");
    for (index, row) in rows.iter().enumerate() {
        output.push_str(if index == 0 { "\n" } else { ",\n" });
        output.push_str(&format!(
            "    {{\"path\": {}, \"depth\": {}, \"bytes\": {}, \"self_bytes\": {}, \"files\": {}, \"newest_mtime\": {}}}",
            json_string(&row.path.display().to_string()),
            scan.nodes[row.id].depth,
            scan.total_bytes[row.id],
            scan.direct_bytes[row.id],
            scan.total_files[row.id],
            json_epoch(scan.newest[row.id])
        ));
    }
    output.push_str(if rows.is_empty() { "],\n" } else { "\n  ],\n" });
    output.push_str("  \"files\": [");
    for (index, (bytes, path, modified)) in scan.files.iter().enumerate() {
        output.push_str(if index == 0 { "\n" } else { ",\n" });
        output.push_str(&format!(
            "    {{\"path\": {}, \"bytes\": {}, \"mtime\": {}}}",
            json_string(&path.display().to_string()),
            bytes,
            json_epoch(*modified)
        ));
    }
    output.push_str(if scan.files.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });
    output.push_str("  \"errors\": [");
    for (index, message) in scan.errors.iter().enumerate() {
        output.push_str(if index == 0 { "" } else { ", " });
        output.push_str(&json_string(message));
    }
    output.push_str("]\n}");
    println!("{output}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempTree(PathBuf);

    impl TempTree {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "rac-usage-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp tree");
            Self(path)
        }

        fn file(&self, relative: &str, bytes: usize) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, vec![b'x'; bytes]).unwrap();
            path
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn apparent() -> UsageOptions {
        UsageOptions {
            apparent: true,
            ..UsageOptions::default()
        }
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("500").unwrap(), 500);
        assert_eq!(parse_size("2K").unwrap(), 2048);
        assert_eq!(parse_size("1.5GiB").unwrap(), 1_610_612_736);
        assert!(parse_size("ten").is_err());
        assert!(parse_size("5X").is_err());
    }

    #[test]
    fn rolls_up_subtrees_and_ranks_children() {
        let tree = TempTree::new();
        tree.file("big/a.bin", 3000);
        tree.file("big/deep/b.bin", 4000);
        tree.file("small/c.bin", 10);
        tree.file("top.bin", 50);

        let options = apparent();
        let result = scan(&tree.0, &options, 4).unwrap();
        let rows = select(&result, &options, now_secs());

        assert_eq!(result.total_bytes[0], 7060);
        assert_eq!(result.total_files[0], 4);
        assert_eq!(result.total_dirs[0], 4);
        let names: Vec<_> = rows
            .iter()
            .map(|row| row.path.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["big", "small"]);
        assert_eq!(result.total_bytes[rows[0].id], 7000);
    }

    #[test]
    fn self_ranking_reports_deep_directories_by_direct_bytes() {
        let tree = TempTree::new();
        tree.file("big/a.bin", 3000);
        tree.file("big/deep/b.bin", 4000);

        let options = UsageOptions {
            by_self: true,
            top: 1,
            ..apparent()
        };
        let result = scan(&tree.0, &options, 2).unwrap();
        let rows = select(&result, &options, now_secs());

        assert_eq!(rows.len(), 1);
        assert!(rows[0].path.ends_with("big/deep"));
        assert_eq!(result.direct_bytes[rows[0].id], 4000);
    }

    #[test]
    fn counts_hardlinks_once_and_skips_symlinks() {
        let tree = TempTree::new();
        let original = tree.file("a/original.bin", 1000);
        fs::hard_link(&original, tree.0.join("a/link.bin")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&tree.0, tree.0.join("a/loop")).unwrap();

        let options = apparent();
        let result = scan(&tree.0, &options, 2).unwrap();

        assert_eq!(result.total_bytes[0], 1000);
        assert_eq!(result.total_files[0], 1);
        #[cfg(unix)]
        assert_eq!(result.skipped_symlinks, 1);
    }

    #[test]
    fn filters_by_size_and_lists_largest_files() {
        let tree = TempTree::new();
        tree.file("big/a.bin", 3000);
        tree.file("big/b.bin", 2000);
        tree.file("small/c.bin", 10);

        let options = UsageOptions {
            files: true,
            top: 2,
            min_size: 1000,
            ..apparent()
        };
        let result = scan(&tree.0, &options, 2).unwrap();
        let rows = select(&result, &options, now_secs());

        assert_eq!(rows.len(), 1);
        let sizes: Vec<u64> = result.files.iter().map(|file| file.0).collect();
        assert_eq!(sizes, [3000, 2000]);
    }

    #[test]
    fn older_than_excludes_recently_modified_directories() {
        let tree = TempTree::new();
        tree.file("fresh/a.bin", 100);

        let options = UsageOptions {
            older_than_days: Some(1),
            ..apparent()
        };
        let result = scan(&tree.0, &options, 2).unwrap();

        assert!(select(&result, &options, now_secs()).is_empty());
        let later = now_secs() + 2 * SECONDS_PER_DAY;
        assert_eq!(select(&result, &options, later).len(), 1);
    }

    #[test]
    fn formats_numbers_and_ages() {
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(grouped(12), "12");
        assert_eq!(format_age(0, 100), "-");
        assert_eq!(format_age(1000, 1000 + 3 * SECONDS_PER_DAY), "3d ago");
    }
}
