//! Lock-safe, symlink-safe Cargo profile locking and non-destructive compaction (`--compact`).
//!
//! Compacts Cargo build/target profile directories in place without wiping hot builds:
//! 1. Acquires all Cargo profile locks (`.cargo-lock`, `.cargo-build-lock`,
//!    `.cargo-artifact-lock`) non-blockingly with `O_NOFOLLOW`, skipping busy builds.
//! 2. Prunes superseded incremental `.rcgu.o`/`.rcgu.dwo` object files left behind by
//!    earlier rustc invocations (especially macOS `split-debuginfo=unpacked`).
//! 3. Prunes units built by older `rustc` toolchains (plus transitive dependents),
//!    excess hashes beyond `--keep-units` per `(package, target-kind)`, and optional
//!    `--max-age` / `--max-size` excess — always preserving transitive dependencies of
//!    kept units via Cargo's fingerprint graph.
//! 4. Trims excess `incremental/<crate>-<id>` caches beyond the surviving unit count.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::{
    format_bytes, json_string, remove_dir_all_parallel, throttle, CargoEnv, Discovery, LogPolicy,
};

const SECONDS_PER_DAY: u64 = 86_400;
const LATEST_RUN_WINDOW: Duration = Duration::from_secs(60);
const CARGO_LOCKS: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];
const TRASH_DIR_NAME: &str = ".rac-trash";

static TRASH_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
const UNIX_O_NOFOLLOW: Option<i32> = Some(0x0100);

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: Option<i32> = Some(0x10000);

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: Option<i32> = Some(0x20000);

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
    ))
))]
const UNIX_O_NOFOLLOW: Option<i32> = None;

#[derive(Debug, Clone)]
pub struct CompactOptions {
    pub clean: bool,
    pub keep_units: Option<usize>,
    pub keep_toolchains: Option<usize>,
    pub max_age_days: Option<u64>,
    pub max_size_bytes: Option<u64>,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            clean: false,
            keep_units: Some(2),
            keep_toolchains: Some(1),
            max_age_days: None,
            max_size_bytes: None,
        }
    }
}

/// Held Cargo profile locks; released automatically on drop.
#[derive(Debug)]
pub struct ProfileLocks {
    _held: Vec<File>,
}

/// Held locks across every Cargo profile directory inside a target/build root.
#[derive(Debug)]
pub struct TargetLocks {
    _profiles: Vec<ProfileLocks>,
}

/// Returns true if `path` is a real directory (not a symlink).
pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// Returns true if `path` is a real regular file (not a symlink).
pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// Opens `path` without following a symlink at the final path component.
fn open_no_follow(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    if let Some(flag) = UNIX_O_NOFOLLOW {
        options.custom_flags(flag);
    }
    options.open(path)
}

/// Creates `path` as a real directory, refusing if a symlink or file already sits there.
fn create_real_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if is_real_dir(path) {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "{} is not a real directory",
                    path.display()
                )))
            }
        }
        Err(err) => Err(err),
    }
}

/// Verifies that `profile` and its Cargo subdirs/lock files are real dirs/files, never symlinks.
pub fn check_profile_dirs(profile: &Path) -> io::Result<()> {
    if !is_real_dir(profile) {
        return Err(io::Error::other(format!(
            "{} is not a real directory",
            profile.display()
        )));
    }
    for subdir in [
        "build",
        ".fingerprint",
        "deps",
        "examples",
        "incremental",
        TRASH_DIR_NAME,
    ] {
        let dir = profile.join(subdir);
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "{} is not a real directory",
                    dir.display()
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    for lock in CARGO_LOCKS {
        let file = profile.join(lock);
        match fs::symlink_metadata(&file) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "{} is not a regular file",
                    file.display()
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Whether `dir` is a Cargo profile directory (holds a Cargo lock and unit artifacts).
pub fn is_profile_dir(dir: &Path) -> bool {
    if !is_real_dir(dir) {
        return false;
    }
    let has_lock = CARGO_LOCKS.iter().any(|lock| is_real_file(&dir.join(lock)));
    has_lock
        && (is_real_dir(&dir.join("build"))
            || is_real_dir(&dir.join(".fingerprint"))
            || is_real_dir(&dir.join("deps")))
}

/// Discovers Cargo profile directories under `target_dir`:
/// `<target_dir>` itself (if a profile), `<target_dir>/<profile>`, and
/// `<target_dir>/<target-triple>/<profile>`, without following symlinks inside `target_dir`.
pub fn profile_dirs(target_dir: &Path) -> io::Result<Vec<PathBuf>> {
    if is_profile_dir(target_dir) {
        return Ok(vec![target_dir.to_path_buf()]);
    }
    let mut profiles = Vec::new();
    for child in direct_subdirectories(target_dir)? {
        if is_profile_dir(&child) {
            profiles.push(child);
            continue;
        }
        for grandchild in real_subdirectories(&child)? {
            if is_profile_dir(&grandchild) {
                profiles.push(grandchild);
            }
        }
    }
    profiles.sort();
    Ok(profiles)
}

fn direct_subdirectories(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut dirs = Vec::new();
    for entry in read {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn real_entries(dir: &Path) -> io::Result<Vec<fs::DirEntry>> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} is not a real directory",
                dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    }
    match fs::read_dir(dir) {
        Ok(read) => read.collect(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

fn real_subdirectories(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    for entry in real_entries(dir)? {
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

/// Acquires all Cargo locks on `profile` without blocking.
///
/// Missing lock files among `.cargo-lock`, `.cargo-build-lock`, and `.cargo-artifact-lock`
/// are created (empty, as Cargo does) and locked so a concurrent Cargo 1.99+ build using a
/// separate `build-dir` cannot start mid-collection. Returns `Ok(None)` if Cargo holds any lock.
pub fn try_lock_profile(profile: &Path) -> io::Result<Option<ProfileLocks>> {
    check_profile_dirs(profile)?;
    let mut held = Vec::with_capacity(CARGO_LOCKS.len());
    for name in CARGO_LOCKS {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        let file = open_no_follow(&profile.join(name), &mut options)?;
        match file.try_lock() {
            Ok(()) => held.push(file),
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
    Ok(Some(ProfileLocks { _held: held }))
}

/// Non-blockingly acquires Cargo locks on every profile directory inside `target_dir`.
///
/// Returns `Ok(None)` if any profile is actively locked by Cargo.
pub fn try_lock_target(target_dir: &Path) -> io::Result<Option<TargetLocks>> {
    let profiles = profile_dirs(target_dir)?;
    let mut held = Vec::with_capacity(profiles.len());
    for profile in profiles {
        match try_lock_profile(&profile)? {
            Some(lock) => held.push(lock),
            None => return Ok(None),
        }
    }
    Ok(Some(TargetLocks { _profiles: held }))
}

/// Returns the newest Cargo build activity time inside `target_dir` by inspecting
/// profile lock files, unit `invoked.timestamp` / fingerprint dirs, and incremental dirs.
pub fn newest_target_activity(target_dir: &Path) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;
    let mut consider = |time: SystemTime| {
        if newest.is_none_or(|prev| time > prev) {
            newest = Some(time);
        }
    };
    let profiles = profile_dirs(target_dir).ok().unwrap_or_default();
    if profiles.is_empty() {
        // Fallback for minimal/non-standard target dirs without Cargo lock files.
        for candidate in [
            target_dir.to_path_buf(),
            target_dir.join(".rustc_info.json"),
            target_dir.join("debug"),
            target_dir.join("release"),
        ] {
            if let Ok(meta) = fs::symlink_metadata(&candidate) {
                if let Ok(modified) = meta.modified() {
                    consider(modified);
                }
            }
        }
        return newest;
    }

    for profile in profiles {
        for lock in CARGO_LOCKS {
            if let Some(m) = modified_time(&profile.join(lock)) {
                consider(m);
            }
        }
        if let Ok(pkg_dirs) = real_subdirectories(&profile.join("build")) {
            for pkg_dir in pkg_dirs {
                if let Ok(unit_dirs) = real_subdirectories(&pkg_dir) {
                    for unit_dir in unit_dirs {
                        if let Some(m) = last_written(&unit_dir.join("fingerprint")) {
                            consider(m);
                        }
                    }
                }
            }
        }
        if let Ok(fp_dirs) = real_subdirectories(&profile.join(".fingerprint")) {
            for fp_dir in fp_dirs {
                if let Some(m) = last_written(&fp_dir) {
                    consider(m);
                }
            }
        }
        if let Ok(inc_dirs) = real_subdirectories(&profile.join("incremental")) {
            for inc_dir in inc_dirs {
                if let Some(m) = modified_time(&inc_dir) {
                    consider(m);
                }
            }
        }
    }
    newest
}

// ---------------------------------------------------------------------------
// Cargo unit layout & fingerprint parsing (zero dependencies)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layout {
    Split,
    Flat,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct UnitId {
    layout: Layout,
    package: String,
    hash: String,
}

fn is_unit_hash(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn split_package_hash(name: &str) -> Option<(&str, &str)> {
    let (package, hash) = name.rsplit_once('-')?;
    if package.is_empty() || !is_unit_hash(hash) {
        return None;
    }
    Some((package, hash))
}

fn unit_hash_in_file_name(name: &str) -> Option<&str> {
    name.match_indices('-').find_map(|(dash, _)| {
        let candidate = name.get(dash + 1..dash + 17)?;
        let rest = &name[dash + 17..];
        (rest.is_empty() || rest.starts_with('.'))
            .then_some(candidate)
            .filter(|h| is_unit_hash(h))
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FingerprintInfo {
    hash: Option<u64>,
    rustc: Option<u64>,
    deps: Vec<u64>,
    target_name: Option<String>,
    krate: Option<String>,
}

fn read_fingerprint(dir: &Path) -> FingerprintInfo {
    let Ok(entries) = real_entries(dir) else {
        return FingerprintInfo::default();
    };
    let mut names: Vec<String> = entries
        .iter()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
        .collect();
    names.sort();
    let Some(name) = names
        .iter()
        .find(|name| names.contains(&format!("{name}.json")))
    else {
        return FingerprintInfo::default();
    };
    let hash = fs::read_to_string(dir.join(name))
        .ok()
        .and_then(|text| parse_le_hex_u64(text.trim()));
    let (rustc, deps) = fs::read(dir.join(format!("{name}.json")))
        .ok()
        .map(|bytes| parse_fingerprint_json(&bytes))
        .unwrap_or((None, Vec::new()));
    FingerprintInfo {
        hash,
        rustc,
        deps,
        krate: crate_of_fingerprint_file(name),
        target_name: Some(name.clone()),
    }
}

fn parse_le_hex_u64(text: &str) -> Option<u64> {
    if text.len() != 16 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 8];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(u64::from_le_bytes(bytes))
}

/// Extracts top-level `"rustc"` (u64) and `"deps"` (last u64 of each inner array) from
/// Cargo's fingerprint JSON using a minimal spec-aware cursor (no external crates).
fn parse_fingerprint_json(bytes: &[u8]) -> (Option<u64>, Vec<u64>) {
    let mut cursor = JsonCursor { bytes, pos: 0 };
    cursor.skip_ws();
    if cursor.peek() != Some(b'{') {
        return (None, Vec::new());
    }
    cursor.pos += 1;

    let mut rustc = None;
    let mut deps = Vec::new();
    loop {
        cursor.skip_ws();
        match cursor.peek() {
            Some(b'}') | None => break,
            Some(b',') => {
                cursor.pos += 1;
                continue;
            }
            _ => {}
        }
        let Some(key) = cursor.parse_string() else {
            break;
        };
        cursor.skip_ws();
        if cursor.peek() != Some(b':') {
            break;
        }
        cursor.pos += 1;
        cursor.skip_ws();
        if key == "rustc" {
            if let Some(value) = cursor.parse_u64() {
                rustc = Some(value);
            } else {
                cursor.skip_value();
            }
        } else if key == "deps" {
            if let Some(parsed) = cursor.parse_deps_array() {
                deps = parsed;
            } else {
                cursor.skip_value();
            }
        } else {
            cursor.skip_value();
        }
    }
    (rustc, deps)
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc as char),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            // Advance past 4 hex digits; fingerprint keys are ASCII.
                            self.pos = (self.pos + 4).min(self.bytes.len());
                            out.push('?');
                        }
                        _ => out.push(esc as char),
                    }
                }
                _ => out.push(b as char),
            }
        }
        None
    }

    fn parse_u64(&mut self) -> Option<u64> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        // Reject floats or exponents.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            self.pos = start;
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse::<u64>()
            .ok()
    }

    /// Parses `"deps": [ [pkg_hash, "name", (optional bool), fp_hash], ... ]`.
    fn parse_deps_array(&mut self) -> Option<Vec<u64>> {
        if self.peek() != Some(b'[') {
            return None;
        }
        self.pos += 1;
        let mut deps = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Some(deps);
                }
                Some(b',') => {
                    self.pos += 1;
                    continue;
                }
                Some(b'[') => {
                    self.pos += 1;
                    let mut last_u64 = None;
                    loop {
                        self.skip_ws();
                        match self.peek() {
                            Some(b']') => {
                                self.pos += 1;
                                break;
                            }
                            Some(b',') => {
                                self.pos += 1;
                                continue;
                            }
                            None => return Some(deps),
                            _ => {
                                if let Some(n) = self.parse_u64() {
                                    last_u64 = Some(n);
                                } else {
                                    last_u64 = None;
                                    self.skip_value();
                                }
                            }
                        }
                    }
                    if let Some(fp_hash) = last_u64 {
                        deps.push(fp_hash);
                    }
                }
                None => return Some(deps),
                _ => self.skip_value(),
            }
        }
    }

    fn skip_value(&mut self) {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string();
            }
            Some(b'{') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    match self.peek() {
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => self.pos += 1,
                        None => break,
                        _ => {
                            let _ = self.parse_string();
                            self.skip_ws();
                            if self.peek() == Some(b':') {
                                self.pos += 1;
                            }
                            self.skip_value();
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => self.pos += 1,
                        None => break,
                        _ => self.skip_value(),
                    }
                }
            }
            Some(_) => {
                while let Some(b) = self.peek() {
                    if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
                        break;
                    }
                    self.pos += 1;
                }
            }
            None => {}
        }
    }
}

/// Extracts the rustc crate name from a fingerprint file stem such as
/// `lib-serde`, `test-lib-my-app`, or `test-integration-test-cli`.
fn crate_of_fingerprint_file(name: &str) -> Option<String> {
    let name = ["test-", "doc-", "run-"]
        .iter()
        .find_map(|flavor| name.strip_prefix(flavor))
        .unwrap_or(name);
    let target = [
        "lib-",
        "bin-",
        "integration-test-",
        "example-",
        "bench-",
        "build-script-",
    ]
    .iter()
    .find_map(|kind| name.strip_prefix(kind))?;
    (!target.is_empty()).then(|| target.replace('-', "_"))
}

fn cache_crate(name: &str) -> Option<&str> {
    let (krate, id) = name.rsplit_once('-')?;
    (!krate.is_empty() && !id.is_empty()).then_some(krate)
}

// ---------------------------------------------------------------------------
// Superseded incremental `.rcgu.o` / `.rcgu.dwo` object detection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectName {
    unit_hash: Option<String>,
    invocation: String,
}

impl ObjectName {
    /// Parses `<crate>[-<16-hex-hash>].<cgu>.<invocation>.rcgu.{o,dwo}`.
    fn parse(name: &str) -> Option<Self> {
        let stem = name
            .strip_suffix(".rcgu.o")
            .or_else(|| name.strip_suffix(".rcgu.dwo"))?;
        let mut parts = stem.rsplitn(3, '.');
        let invocation = parts.next()?;
        let cgu = parts.next()?;
        let prefix = parts.next()?;
        let is_base36 = |part: &str| {
            !part.is_empty() && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z'))
        };
        if prefix.is_empty() || !is_base36(cgu) || !is_base36(invocation) {
            return None;
        }
        let unit_hash = prefix
            .rsplit_once('-')
            .and_then(|(_, h)| is_unit_hash(h).then(|| h.to_owned()));
        Some(Self {
            unit_hash,
            invocation: invocation.to_owned(),
        })
    }
}

#[derive(Debug, Clone)]
struct ObjectEntry {
    path: PathBuf,
    invocation: String,
    modified: SystemTime,
}

/// Returns objects belonging to invocations before the unit's current invocation.
/// When no invocation has an object written at or after `invoked`, nothing is superseded.
fn superseded_objects(invoked: SystemTime, objects: &[ObjectEntry]) -> Vec<PathBuf> {
    let current: BTreeSet<&str> = objects
        .iter()
        .filter(|obj| obj.modified >= invoked)
        .map(|obj| obj.invocation.as_str())
        .collect();
    if current.is_empty() {
        return Vec::new();
    }
    objects
        .iter()
        .filter(|obj| !current.contains(obj.invocation.as_str()))
        .map(|obj| obj.path.clone())
        .collect()
}

/// Pre-unlink stat snapshot for hardlink-accurate byte accounting.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct FileStat {
    dev: u64,
    ino: u64,
    links: u64,
    bytes: u64,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy)]
struct FileStat {
    bytes: u64,
}

fn snapshot_file_stats(paths: &[PathBuf]) -> Vec<(PathBuf, Option<FileStat>)> {
    paths
        .iter()
        .map(|path| {
            let stat = fs::symlink_metadata(path).ok().map(|meta| {
                #[cfg(unix)]
                {
                    FileStat {
                        dev: meta.dev(),
                        ino: meta.ino(),
                        links: meta.nlink(),
                        bytes: meta.blocks().saturating_mul(512),
                    }
                }
                #[cfg(not(unix))]
                {
                    FileStat { bytes: meta.len() }
                }
            });
            (path.clone(), stat)
        })
        .collect()
}

/// Allocated bytes actually freed when removing entries from a pre-unlink snapshot.
fn freed_bytes_from_stats(stats: &[FileStat]) -> u64 {
    #[cfg(unix)]
    {
        let mut inodes: BTreeMap<(u64, u64), (u64, u64, u64)> = BTreeMap::new();
        for stat in stats {
            let entry = inodes
                .entry((stat.dev, stat.ino))
                .or_insert((0, stat.links, stat.bytes));
            entry.0 += 1;
        }
        inodes
            .values()
            .filter(|(removed, links, _)| removed >= links)
            .map(|(_, _, bytes)| *bytes)
            .sum()
    }
    #[cfg(not(unix))]
    {
        stats.iter().map(|stat| stat.bytes).sum()
    }
}

fn allocated_tree_bytes(path: &Path) -> u64 {
    #[cfg(unix)]
    let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();

    fn walk(path: &Path, #[cfg(unix)] seen: &mut BTreeSet<(u64, u64)>) -> u64 {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return 0;
        };
        if meta.file_type().is_symlink() {
            return 0;
        }
        #[cfg(unix)]
        let own = if meta.is_file() && meta.nlink() > 1 {
            if seen.insert((meta.dev(), meta.ino())) {
                meta.blocks().saturating_mul(512)
            } else {
                0
            }
        } else {
            meta.blocks().saturating_mul(512)
        };
        #[cfg(not(unix))]
        let own = if meta.is_file() { meta.len() } else { 0 };
        if !meta.is_dir() {
            return own;
        }
        let Ok(entries) = fs::read_dir(path) else {
            return own;
        };
        own.saturating_add(
            entries
                .flatten()
                .map(|entry| {
                    #[cfg(unix)]
                    {
                        walk(&entry.path(), seen)
                    }
                    #[cfg(not(unix))]
                    {
                        walk(&entry.path())
                    }
                })
                .sum(),
        )
    }

    #[cfg(unix)]
    {
        walk(path, &mut seen)
    }
    #[cfg(not(unix))]
    {
        walk(path)
    }
}

fn modified_time(path: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

fn last_written(fingerprint_dir: &Path) -> Option<SystemTime> {
    if !is_real_dir(fingerprint_dir) {
        return None;
    }
    let ts = fingerprint_dir.join("invoked.timestamp");
    if is_real_file(&ts) {
        if let Some(m) = modified_time(&ts) {
            return Some(m);
        }
    }
    let own = modified_time(fingerprint_dir)?;
    let newest_entry = fs::read_dir(fingerprint_dir)
        .ok()?
        .flatten()
        .filter_map(|entry| modified_time(&entry.path()))
        .max();
    Some(newest_entry.map_or(own, |e| e.max(own)))
}

// ---------------------------------------------------------------------------
// Profile scanning & compaction planning
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DiskUnit {
    id: UnitId,
    /// Paths to remove; `paths[0]` always holds the fingerprint so removing it first
    /// invalidates the unit atomically for Cargo.
    paths: Vec<PathBuf>,
    fingerprint_dir: PathBuf,
    modified: Option<SystemTime>,
    fp: FingerprintInfo,
}

#[derive(Debug, Clone)]
struct DiskIncremental {
    name: String,
    path: PathBuf,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitRemovalReason {
    StaleRustc,
    ExcessHash,
    MaxAge,
    MaxSize,
}

#[derive(Debug, Default)]
pub struct ProfileCompactReport {
    pub profile: PathBuf,
    pub status: String,
    pub units_total: usize,
    pub units_removed: usize,
    pub stale_rustc_units: usize,
    pub excess_hash_units: usize,
    pub aged_units: usize,
    pub size_capped_units: usize,
    pub incremental_removed: usize,
    pub superseded_object_files: usize,
    pub reclaimed_bytes: u64,
    pub unit_reclaimed_bytes: u64,
    pub incremental_reclaimed_bytes: u64,
    pub superseded_object_bytes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug)]
struct CompactReport {
    root: PathBuf,
    mode: &'static str,
    keep_units: Option<usize>,
    keep_toolchains: Option<usize>,
    max_age_days: Option<u64>,
    max_size_bytes: Option<u64>,
    elapsed_ms: u128,
    profiles: Vec<ProfileCompactReport>,
    outside_targets: Vec<PathBuf>,
    total_reclaimed_bytes: u64,
    total_units_removed: usize,
    total_incremental_removed: usize,
    total_superseded_object_files: usize,
    busy_profiles: usize,
    errors: Vec<String>,
}

fn scan_units(profile: &Path) -> io::Result<Vec<DiskUnit>> {
    let mut units = Vec::new();
    // Split layout: <profile>/build/<package>/<hash>/
    for pkg_dir in real_subdirectories(&profile.join("build"))? {
        let Some(package) = pkg_dir.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        for hash_dir in real_subdirectories(&pkg_dir)? {
            let Some(hash) = hash_dir
                .file_name()
                .and_then(OsStr::to_str)
                .filter(|h| is_unit_hash(h))
            else {
                continue;
            };
            let fingerprint_dir = hash_dir.join("fingerprint");
            let modified = last_written(&fingerprint_dir);
            let fp = read_fingerprint(&fingerprint_dir);
            units.push(DiskUnit {
                id: UnitId {
                    layout: Layout::Split,
                    package: package.to_owned(),
                    hash: hash.to_owned(),
                },
                paths: vec![hash_dir],
                fingerprint_dir,
                modified,
                fp,
            });
        }
    }

    // Flat layout: <profile>/.fingerprint/<package>-<hash>/ + deps/ + examples/ + build/<package>-<hash>/
    let fp_dirs = real_subdirectories(&profile.join(".fingerprint"))?;
    if !fp_dirs.is_empty() {
        let mut by_hash: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for dir_name in ["deps", "examples"] {
            for entry in real_entries(&profile.join(dir_name))? {
                let path = entry.path();
                if let Some(hash) = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .and_then(unit_hash_in_file_name)
                {
                    by_hash.entry(hash.to_owned()).or_default().push(path);
                }
            }
        }
        let flat_build = profile.join("build");
        let has_flat_build = is_real_dir(&flat_build);
        for fp_dir in fp_dirs {
            let Some(name) = fp_dir
                .file_name()
                .and_then(OsStr::to_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let Some((package, hash)) = split_package_hash(&name) else {
                continue;
            };
            let modified = last_written(&fp_dir);
            let fp = read_fingerprint(&fp_dir);
            let mut paths = vec![fp_dir.clone()];
            if has_flat_build {
                let build_script_dir = flat_build.join(&name);
                if is_real_dir(&build_script_dir) {
                    paths.push(build_script_dir);
                }
            }
            if let Some(extra) = by_hash.remove(hash) {
                paths.extend(extra);
            }
            units.push(DiskUnit {
                id: UnitId {
                    layout: Layout::Flat,
                    package: package.to_owned(),
                    hash: hash.to_owned(),
                },
                paths,
                fingerprint_dir: fp_dir,
                modified,
                fp,
            });
        }
    }

    Ok(units)
}

fn scan_incremental(profile: &Path) -> io::Result<Vec<DiskIncremental>> {
    let mut caches = Vec::new();
    for dir in real_subdirectories(&profile.join("incremental"))? {
        let Some(name) = dir.file_name().and_then(OsStr::to_str).map(str::to_owned) else {
            continue;
        };
        let modified = modified_time(&dir);
        caches.push(DiskIncremental {
            name,
            path: dir,
            modified,
        });
    }
    Ok(caches)
}

/// Computes `effective_mtime[i] = max(modified[i], max_{j depends on i} effective_mtime[j])`
/// so a dependency built days ago inherits the freshness of any newer unit that depends on it.
fn compute_effective_mtimes(units: &[DiskUnit]) -> Vec<Option<SystemTime>> {
    let mut by_fp: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, unit) in units.iter().enumerate() {
        if let Some(fp_hash) = unit.fp.hash {
            by_fp.entry(fp_hash).or_default().push(idx);
        }
    }
    let mut eff: Vec<Option<SystemTime>> = units.iter().map(|u| u.modified).collect();
    // Fixed-point propagation; Cargo dep graphs are shallow DAGs so this converges in a few passes.
    for _ in 0..units.len().clamp(1, 64) {
        let mut changed = false;
        for (idx, unit) in units.iter().enumerate() {
            let Some(my_time) = eff[idx] else {
                continue;
            };
            for dep_fp in &unit.fp.deps {
                if let Some(dep_indices) = by_fp.get(dep_fp) {
                    for &dep_idx in dep_indices {
                        if eff[dep_idx].is_none_or(|prev| my_time > prev) {
                            eff[dep_idx] = Some(my_time);
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    eff
}

/// Plans which units to remove, protecting transitive dependencies of kept units.
fn plan_unit_removals(
    units: &[DiskUnit],
    options: &CompactOptions,
    now: SystemTime,
) -> BTreeMap<usize, UnitRemovalReason> {
    let mut removals: BTreeMap<usize, UnitRemovalReason> = BTreeMap::new();
    if units.is_empty() {
        return removals;
    }

    let mut by_fp: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); units.len()];
    for (idx, unit) in units.iter().enumerate() {
        if let Some(fp_hash) = unit.fp.hash {
            by_fp.entry(fp_hash).or_default().push(idx);
        }
    }
    for (idx, unit) in units.iter().enumerate() {
        for dep_fp in &unit.fp.deps {
            if let Some(dep_indices) = by_fp.get(dep_fp) {
                for &dep_idx in dep_indices {
                    dependents[dep_idx].push(idx);
                }
            }
        }
    }

    // Layer 1: stale rustc toolchains + transitive dependents.
    if let Some(keep_tc) = options.keep_toolchains {
        if keep_tc > 0 {
            let mut rustc_newest: BTreeMap<u64, SystemTime> = BTreeMap::new();
            for unit in units {
                if let (Some(rustc), Some(modified)) = (unit.fp.rustc, unit.modified) {
                    rustc_newest
                        .entry(rustc)
                        .and_modify(|prev| {
                            if modified > *prev {
                                *prev = modified;
                            }
                        })
                        .or_insert(modified);
                }
            }
            if rustc_newest.len() > keep_tc {
                let mut ranked: Vec<(SystemTime, u64)> =
                    rustc_newest.into_iter().map(|(r, t)| (t, r)).collect();
                ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
                let active_rustcs: BTreeSet<u64> =
                    ranked.into_iter().take(keep_tc).map(|(_, r)| r).collect();

                let mut queue = Vec::new();
                for (idx, unit) in units.iter().enumerate() {
                    if let Some(rustc) = unit.fp.rustc {
                        if !active_rustcs.contains(&rustc) {
                            removals.insert(idx, UnitRemovalReason::StaleRustc);
                            queue.push(idx);
                        }
                    }
                }
                while let Some(stale_idx) = queue.pop() {
                    for &dep_of in &dependents[stale_idx] {
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            removals.entry(dep_of)
                        {
                            entry.insert(UnitRemovalReason::StaleRustc);
                            queue.push(dep_of);
                        }
                    }
                }
            }
        }
    }

    let eff_mtimes = compute_effective_mtimes(units);
    let newest_active_mtime = units
        .iter()
        .enumerate()
        .filter(|(idx, _)| !removals.contains_key(idx))
        .filter_map(|(idx, _)| eff_mtimes[idx])
        .max();
    let latest_cutoff = newest_active_mtime.and_then(|t| t.checked_sub(LATEST_RUN_WINDOW));
    let is_latest_batch = |idx: usize| -> bool {
        match (eff_mtimes[idx], latest_cutoff) {
            (Some(t), Some(cutoff)) => t >= cutoff,
            _ => false,
        }
    };

    // Layer 2: per-(package, target_name) hash deduplication (`--keep-units`) & `--max-age`.
    let age_cutoff = options.max_age_days.and_then(|days| {
        now.checked_sub(Duration::from_secs(days.saturating_mul(SECONDS_PER_DAY)))
    });

    let mut kept_roots: BTreeSet<usize> = BTreeSet::new();
    let mut groups: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (idx, unit) in units.iter().enumerate() {
        if removals.contains_key(&idx) {
            continue;
        }
        match unit.fp.target_name.as_deref() {
            Some(target_name) => {
                groups
                    .entry((unit.id.package.as_str(), target_name))
                    .or_default()
                    .push(idx);
            }
            // Conservatively keep units whose fingerprint could not be identified.
            None => {
                kept_roots.insert(idx);
            }
        }
    }

    let mut candidate_excess: BTreeSet<usize> = BTreeSet::new();
    let mut candidate_aged: BTreeSet<usize> = BTreeSet::new();
    for indices in groups.values_mut() {
        indices.sort_by(|&a, &b| {
            eff_mtimes[b]
                .cmp(&eff_mtimes[a])
                .then_with(|| units[b].id.hash.cmp(&units[a].id.hash))
        });
        for (rank, &idx) in indices.iter().enumerate() {
            let latest = is_latest_batch(idx);
            let within_keep = options.keep_units.is_none_or(|n| n == 0 || rank < n);
            let too_old = age_cutoff
                .is_some_and(|cutoff| eff_mtimes[idx].is_some_and(|t| t < cutoff) && !latest);
            if latest || (within_keep && !too_old) {
                kept_roots.insert(idx);
            } else if !within_keep {
                candidate_excess.insert(idx);
            } else {
                candidate_aged.insert(idx);
            }
        }
    }

    // Protect transitive dependencies of every kept root.
    let mut protected = kept_roots.clone();
    let mut stack: Vec<usize> = kept_roots.into_iter().collect();
    while let Some(idx) = stack.pop() {
        for dep_fp in &units[idx].fp.deps {
            if let Some(dep_indices) = by_fp.get(dep_fp) {
                for &dep_idx in dep_indices {
                    if !removals.contains_key(&dep_idx) && protected.insert(dep_idx) {
                        stack.push(dep_idx);
                    }
                }
            }
        }
    }

    for idx in candidate_excess {
        if !protected.contains(&idx) {
            removals.insert(idx, UnitRemovalReason::ExcessHash);
        }
    }
    for idx in candidate_aged {
        if !protected.contains(&idx) {
            removals.insert(idx, UnitRemovalReason::MaxAge);
        }
    }

    removals
}

/// Applies an optional per-profile `--max-size` cap by evicting the oldest non-latest units
/// (ordered by `effective_mtime`, never dropping a dependency of a still-kept unit).
fn apply_max_size_cap(
    units: &[DiskUnit],
    unit_sizes: &[u64],
    kept_incremental_bytes: u64,
    superseded_object_bytes: u64,
    cap: u64,
    removals: &mut BTreeMap<usize, UnitRemovalReason>,
) {
    let mut current_bytes: u64 = kept_incremental_bytes;
    for (idx, &bytes) in unit_sizes.iter().enumerate() {
        if !removals.contains_key(&idx) {
            current_bytes = current_bytes.saturating_add(bytes);
        }
    }
    current_bytes = current_bytes.saturating_sub(superseded_object_bytes);
    if current_bytes <= cap {
        return;
    }

    let eff_mtimes = compute_effective_mtimes(units);
    let newest_active_mtime = units
        .iter()
        .enumerate()
        .filter(|(idx, _)| !removals.contains_key(idx))
        .filter_map(|(idx, _)| eff_mtimes[idx])
        .max();
    let latest_cutoff = newest_active_mtime.and_then(|t| t.checked_sub(LATEST_RUN_WINDOW));

    let mut by_fp: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); units.len()];
    for (idx, unit) in units.iter().enumerate() {
        if let Some(fp_hash) = unit.fp.hash {
            by_fp.entry(fp_hash).or_default().push(idx);
        }
    }
    for (idx, unit) in units.iter().enumerate() {
        for dep_fp in &unit.fp.deps {
            if let Some(dep_indices) = by_fp.get(dep_fp) {
                for &dep_idx in dep_indices {
                    dependents[dep_idx].push(idx);
                }
            }
        }
    }

    let mut evictable: Vec<usize> = (0..units.len())
        .filter(|idx| {
            !removals.contains_key(idx)
                && units[*idx].fp.target_name.is_some()
                && !latest_cutoff
                    .is_some_and(|cutoff| eff_mtimes[*idx].is_some_and(|t| t >= cutoff))
        })
        .collect();
    // Oldest effective_mtime first; tie-break largest first to shed bloat quickly.
    evictable.sort_by(|&a, &b| {
        eff_mtimes[a]
            .cmp(&eff_mtimes[b])
            .then_with(|| unit_sizes[b].cmp(&unit_sizes[a]))
            .then_with(|| units[a].id.hash.cmp(&units[b].id.hash))
    });

    // Repeated passes handle dependency chains where a dependent is evicted in an earlier pass.
    loop {
        if current_bytes <= cap {
            break;
        }
        let mut evicted_any = false;
        for &idx in &evictable {
            if current_bytes <= cap {
                break;
            }
            if removals.contains_key(&idx) {
                continue;
            }
            let still_needed = dependents[idx]
                .iter()
                .any(|dep_of| !removals.contains_key(dep_of));
            if still_needed {
                continue;
            }
            removals.insert(idx, UnitRemovalReason::MaxSize);
            current_bytes = current_bytes.saturating_sub(unit_sizes[idx]);
            evicted_any = true;
        }
        if !evicted_any {
            break;
        }
    }
}

/// Scans kept units in `profile` for superseded `.rcgu.o` / `.rcgu.dwo` object files.
fn scan_superseded_objects(
    profile: &Path,
    units: &[DiskUnit],
    removals: &BTreeMap<usize, UnitRemovalReason>,
) -> io::Result<Vec<PathBuf>> {
    let mut superseded = Vec::new();
    let mut kept_flat_hashes: BTreeMap<&str, &DiskUnit> = BTreeMap::new();

    for (idx, unit) in units.iter().enumerate() {
        if removals.contains_key(&idx) {
            continue;
        }
        match unit.id.layout {
            Layout::Split => {
                let unit_dir = &unit.paths[0];
                let out_dir = unit_dir.join("out");
                if !is_real_dir(&unit.fingerprint_dir) {
                    continue;
                }
                let invoked_path = unit.fingerprint_dir.join("invoked.timestamp");
                if !is_real_file(&invoked_path) {
                    continue;
                }
                let Some(invoked) = modified_time(&invoked_path) else {
                    continue;
                };
                let mut candidates = Vec::new();
                for entry in real_entries(&out_dir)? {
                    if !entry.file_type()?.is_file() {
                        continue;
                    }
                    if let Some(parsed) = entry.file_name().to_str().and_then(ObjectName::parse) {
                        candidates.push((entry.path(), parsed.invocation));
                    }
                }
                let invocations: BTreeSet<&str> =
                    candidates.iter().map(|(_, inv)| inv.as_str()).collect();
                if invocations.len() < 2 {
                    continue;
                }
                let objects: Vec<ObjectEntry> = candidates
                    .into_iter()
                    .filter_map(|(path, invocation)| {
                        Some(ObjectEntry {
                            modified: modified_time(&path)?,
                            path,
                            invocation,
                        })
                    })
                    .collect();
                superseded.extend(superseded_objects(invoked, &objects));
            }
            Layout::Flat => {
                kept_flat_hashes.insert(unit.id.hash.as_str(), unit);
            }
        }
    }

    if !kept_flat_hashes.is_empty() {
        let mut flat_by_hash: BTreeMap<String, Vec<(PathBuf, String)>> = BTreeMap::new();
        for dir_name in ["deps", "examples"] {
            for entry in real_entries(&profile.join(dir_name))? {
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let Some(parsed) = entry.file_name().to_str().and_then(ObjectName::parse) else {
                    continue;
                };
                let Some(hash) = parsed.unit_hash else {
                    continue;
                };
                if kept_flat_hashes.contains_key(hash.as_str()) {
                    flat_by_hash
                        .entry(hash)
                        .or_default()
                        .push((entry.path(), parsed.invocation));
                }
            }
        }
        for (hash, candidates) in flat_by_hash {
            let invocations: BTreeSet<&str> =
                candidates.iter().map(|(_, inv)| inv.as_str()).collect();
            if invocations.len() < 2 {
                continue;
            }
            let Some(unit) = kept_flat_hashes.get(hash.as_str()) else {
                continue;
            };
            let invoked_path = unit.fingerprint_dir.join("invoked.timestamp");
            let Some(invoked) = is_real_file(&invoked_path)
                .then(|| modified_time(&invoked_path))
                .flatten()
            else {
                continue;
            };
            let objects: Vec<ObjectEntry> = candidates
                .into_iter()
                .filter_map(|(path, invocation)| {
                    Some(ObjectEntry {
                        modified: modified_time(&path)?,
                        path,
                        invocation,
                    })
                })
                .collect();
            superseded.extend(superseded_objects(invoked, &objects));
        }
    }

    Ok(superseded)
}

/// Plans excess `incremental/<crate>-<id>` caches beyond the surviving unit count per crate.
fn plan_extra_incremental(
    caches: &[DiskIncremental],
    units: &[DiskUnit],
    removals: &BTreeMap<usize, UnitRemovalReason>,
) -> Vec<usize> {
    let mut units_left: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, unit) in units.iter().enumerate() {
        if !removals.contains_key(&idx) {
            if let Some(krate) = unit.fp.krate.as_deref() {
                *units_left.entry(krate).or_default() += 1;
            }
        }
    }
    let mut by_crate: BTreeMap<&str, Vec<(SystemTime, usize)>> = BTreeMap::new();
    for (idx, cache) in caches.iter().enumerate() {
        if let (Some(krate), Some(modified)) = (cache_crate(&cache.name), cache.modified) {
            by_crate.entry(krate).or_default().push((modified, idx));
        }
    }
    let mut remove_indices = Vec::new();
    for (krate, mut list) in by_crate {
        let keep = units_left.get(krate).copied().unwrap_or(0);
        list.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| caches[a.1].name.cmp(&caches[b.1].name))
        });
        for (_, idx) in list.into_iter().skip(keep) {
            remove_indices.push(idx);
        }
    }
    remove_indices.sort();
    remove_indices
}

/// Compacts (or dry-run plans) a single Cargo profile directory.
pub fn compact_profile(
    profile: &Path,
    options: &CompactOptions,
    now: SystemTime,
) -> ProfileCompactReport {
    let mut report = ProfileCompactReport {
        profile: profile.to_path_buf(),
        status: if options.clean {
            "clean".to_string()
        } else {
            "planned".to_string()
        },
        ..Default::default()
    };

    if let Err(err) = check_profile_dirs(profile) {
        report.status = "error".to_string();
        report.errors.push(format!(
            "refusing unsafe profile {}: {err}",
            profile.display()
        ));
        return report;
    }

    let cargo_locks = if options.clean {
        match try_lock_profile(profile) {
            Ok(Some(locks)) => Some(locks),
            Ok(None) => {
                report.status = "skipped-busy-cargo-lock".to_string();
                return report;
            }
            Err(err) => {
                report.status = "error".to_string();
                report
                    .errors
                    .push(format!("cannot lock profile {}: {err}", profile.display()));
                return report;
            }
        }
    } else {
        None
    };

    let units = match scan_units(profile) {
        Ok(units) => units,
        Err(err) => {
            report.status = "error".to_string();
            report
                .errors
                .push(format!("cannot scan units in {}: {err}", profile.display()));
            return report;
        }
    };
    let caches = match scan_incremental(profile) {
        Ok(caches) => caches,
        Err(err) => {
            report.status = "error".to_string();
            report.errors.push(format!(
                "cannot scan incremental caches in {}: {err}",
                profile.display()
            ));
            return report;
        }
    };
    report.units_total = units.len();

    let mut removals = plan_unit_removals(&units, options, now);

    // Scan superseded `.rcgu.o` files before applying `--max-size` so free object-file
    // savings count toward the size budget before evicting warm units.
    let mut superseded = match scan_superseded_objects(profile, &units, &removals) {
        Ok(paths) => paths,
        Err(err) => {
            report.status = "error".to_string();
            report.errors.push(format!(
                "refusing unsafe objects in {}: {err}",
                profile.display()
            ));
            return report;
        }
    };

    // Measure unit sizes when needed for --max-size or reporting.
    let unit_sizes: Vec<u64> = if options.max_size_bytes.is_some() {
        units
            .iter()
            .map(|u| u.paths.iter().map(|p| allocated_tree_bytes(p)).sum())
            .collect()
    } else {
        units
            .iter()
            .enumerate()
            .map(|(idx, u)| {
                if removals.contains_key(&idx) {
                    u.paths.iter().map(|p| allocated_tree_bytes(p)).sum()
                } else {
                    0
                }
            })
            .collect()
    };

    if let Some(cap) = options.max_size_bytes {
        let pre_extra_caches: BTreeSet<usize> = plan_extra_incremental(&caches, &units, &removals)
            .into_iter()
            .collect();
        let kept_inc_bytes: u64 = caches
            .iter()
            .enumerate()
            .filter(|(idx, _)| !pre_extra_caches.contains(idx))
            .map(|(_, c)| allocated_tree_bytes(&c.path))
            .sum();
        let pre_obj_stats: Vec<FileStat> = snapshot_file_stats(&superseded)
            .into_iter()
            .filter_map(|(_, s)| s)
            .collect();
        let pre_obj_bytes = freed_bytes_from_stats(&pre_obj_stats);
        let prev_removed_count = removals.len();
        apply_max_size_cap(
            &units,
            &unit_sizes,
            kept_inc_bytes,
            pre_obj_bytes,
            cap,
            &mut removals,
        );
        // Drop any superseded objects belonging to units newly evicted by --max-size.
        if removals.len() > prev_removed_count {
            superseded = match scan_superseded_objects(profile, &units, &removals) {
                Ok(paths) => paths,
                Err(err) => {
                    report.status = "error".to_string();
                    report.errors.push(format!(
                        "refusing unsafe objects in {}: {err}",
                        profile.display()
                    ));
                    return report;
                }
            };
        }
    }

    let extra_caches = plan_extra_incremental(&caches, &units, &removals);
    let superseded_stats = snapshot_file_stats(&superseded);
    let planned_obj_stats: Vec<FileStat> =
        superseded_stats.iter().filter_map(|(_, s)| *s).collect();
    let unit_bytes: u64 = removals.keys().map(|&idx| unit_sizes[idx]).sum();
    let inc_bytes: u64 = extra_caches
        .iter()
        .map(|&idx| allocated_tree_bytes(&caches[idx].path))
        .sum();
    let obj_bytes = freed_bytes_from_stats(&planned_obj_stats);

    for reason in removals.values() {
        match reason {
            UnitRemovalReason::StaleRustc => report.stale_rustc_units += 1,
            UnitRemovalReason::ExcessHash => report.excess_hash_units += 1,
            UnitRemovalReason::MaxAge => report.aged_units += 1,
            UnitRemovalReason::MaxSize => report.size_capped_units += 1,
        }
    }

    if !options.clean {
        report.units_removed = removals.len();
        report.incremental_removed = extra_caches.len();
        report.superseded_object_files = superseded.len();
        report.unit_reclaimed_bytes = unit_bytes;
        report.incremental_reclaimed_bytes = inc_bytes;
        report.superseded_object_bytes = obj_bytes;
        report.reclaimed_bytes = unit_bytes
            .saturating_add(inc_bytes)
            .saturating_add(obj_bytes);
        report.status = if report.reclaimed_bytes > 0
            || report.units_removed > 0
            || report.incremental_removed > 0
            || report.superseded_object_files > 0
        {
            "planned-compact".to_string()
        } else {
            "already-compact".to_string()
        };
        return report;
    }

    let has_work = !removals.is_empty() || !extra_caches.is_empty() || !superseded.is_empty();
    if !has_work {
        report.status = "already-compact".to_string();
        return report;
    }

    // Move planned units and incremental caches into `<profile>/.rac-trash/<run>` while
    // holding Cargo's locks (fingerprint path first!), then drop locks before `rm -rf`.
    let trash_root = profile.join(TRASH_DIR_NAME);
    let mut created_trash = false;
    let run_trash = trash_root.join(format!(
        "run-{}-{}",
        std::process::id(),
        TRASH_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut ensure_trash = |errors: &mut Vec<String>| -> Option<PathBuf> {
        if !created_trash {
            if let Err(err) = create_real_dir(&trash_root) {
                errors.push(format!("cannot create {}: {err}", trash_root.display()));
                return None;
            }
            if let Err(err) = create_real_dir(&run_trash) {
                errors.push(format!("cannot create {}: {err}", run_trash.display()));
                return None;
            }
            created_trash = true;
        }
        Some(run_trash.clone())
    };

    let mut moved_seq = 0usize;
    let mut removed_split_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut actual_unit_bytes = 0u64;
    let mut actual_units_removed = 0usize;

    for &idx in removals.keys() {
        let Some(trash_dir) = ensure_trash(&mut report.errors) else {
            break;
        };
        let unit = &units[idx];
        let mut unit_ok = true;
        for path in &unit.paths {
            let dest = trash_dir.join(format!("u-{moved_seq}"));
            moved_seq += 1;
            match fs::rename(path, &dest) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    report
                        .errors
                        .push(format!("cannot move {} to trash: {err}", path.display()));
                    unit_ok = false;
                    break;
                }
            }
        }
        if unit_ok {
            actual_units_removed += 1;
            actual_unit_bytes = actual_unit_bytes.saturating_add(unit_sizes[idx]);
            if unit.id.layout == Layout::Split {
                removed_split_pkgs.insert(unit.id.package.clone());
            }
        }
    }

    let mut actual_inc_bytes = 0u64;
    let mut actual_inc_removed = 0usize;
    for &idx in &extra_caches {
        let Some(trash_dir) = ensure_trash(&mut report.errors) else {
            break;
        };
        let cache = &caches[idx];
        let bytes = allocated_tree_bytes(&cache.path);
        let dest = trash_dir.join(format!("i-{moved_seq}"));
        moved_seq += 1;
        match fs::rename(&cache.path, &dest) {
            Ok(()) => {
                actual_inc_removed += 1;
                actual_inc_bytes = actual_inc_bytes.saturating_add(bytes);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => report.errors.push(format!(
                "cannot move incremental cache {} to trash: {err}",
                cache.path.display()
            )),
        }
    }

    let mut removed_obj_count = 0usize;
    let mut removed_obj_stats = Vec::new();
    for (path, stat) in &superseded_stats {
        match fs::remove_file(path) {
            Ok(()) => {
                removed_obj_count += 1;
                if let Some(stat) = stat {
                    removed_obj_stats.push(*stat);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => report.errors.push(format!(
                "cannot remove superseded object {}: {err}",
                path.display()
            )),
        }
    }
    let actual_obj_bytes = freed_bytes_from_stats(&removed_obj_stats);

    // Release Cargo's locks before deleting the moved trees on disk.
    drop(cargo_locks);

    if created_trash {
        if let Err(err) = remove_dir_all_parallel(&run_trash, 4) {
            report
                .errors
                .push(format!("cannot empty trash {}: {err}", run_trash.display()));
        }
        let _ = fs::remove_dir(&trash_root);
    }

    for pkg in removed_split_pkgs {
        let _ = fs::remove_dir(profile.join("build").join(pkg));
    }

    report.units_removed = actual_units_removed;
    report.incremental_removed = actual_inc_removed;
    report.superseded_object_files = removed_obj_count;
    report.unit_reclaimed_bytes = actual_unit_bytes;
    report.incremental_reclaimed_bytes = actual_inc_bytes;
    report.superseded_object_bytes = actual_obj_bytes;
    report.reclaimed_bytes = actual_unit_bytes
        .saturating_add(actual_inc_bytes)
        .saturating_add(actual_obj_bytes);
    report.status = if report.errors.is_empty() {
        "compacted".to_string()
    } else {
        "compacted-with-errors".to_string()
    };
    report
}

// ---------------------------------------------------------------------------
// Top-level `--compact` entrypoint
// ---------------------------------------------------------------------------

pub fn run(
    root: &Path,
    options: &CompactOptions,
    json: bool,
    jobs: usize,
    scan_threads: usize,
) -> Result<(), String> {
    let started = Instant::now();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_env = CargoEnv::from_env(home.as_deref());
    let log_policy = LogPolicy::from_home(home.as_deref());
    let current_exe = fs::canonicalize(std::env::current_exe().unwrap_or_default()).ok();

    eprintln!(
        "[compact] discovering Cargo profile directories under {} ({scan_threads} scan threads)",
        root.display()
    );

    let mut profiles_set = BTreeSet::new();
    let mut errors = Vec::new();
    let mut outside_targets = Vec::new();

    // Support pointing ROOT directly at a profile dir or a single target/build dir.
    if is_profile_dir(root) {
        profiles_set.insert(root.to_path_buf());
    } else if crate::has_rust_marker(root) {
        match profile_dirs(root) {
            Ok(found) => profiles_set.extend(found),
            Err(err) => errors.push(format!(
                "cannot inspect profiles in {}: {err}",
                root.display()
            )),
        }
    } else {
        let discovery: Discovery = crate::discover_with_threads(
            root,
            current_exe.as_deref(),
            false,
            &log_policy,
            &cargo_env,
            home.as_deref(),
            scan_threads,
        )?;
        errors.extend(discovery.errors);
        outside_targets = discovery
            .outside_targets
            .into_iter()
            .map(|t| t.path)
            .collect();
        for target in discovery.targets {
            if target.kind == "non-rust-target" || target.kind == "protected-target" {
                continue;
            }
            match profile_dirs(&target.path) {
                Ok(found) => profiles_set.extend(found),
                Err(err) => errors.push(format!(
                    "cannot inspect profiles in {}: {err}",
                    target.path.display()
                )),
            }
        }
    }

    let profile_list: Vec<PathBuf> = profiles_set.into_iter().collect();
    let now = SystemTime::now();
    let worker_count = jobs.max(1).min(profile_list.len().max(1));

    if !profile_list.is_empty() {
        eprintln!(
            "[compact] {} {} profile directory(s) with {worker_count} worker(s)",
            if options.clean {
                "compacting"
            } else {
                "planning"
            },
            profile_list.len()
        );
    }

    let next_index = std::sync::atomic::AtomicUsize::new(0);
    let results: Mutex<Vec<ProfileCompactReport>> =
        Mutex::new(Vec::with_capacity(profile_list.len()));

    if !profile_list.is_empty() {
        thread::scope(|scope| {
            for _ in 0..worker_count {
                let profile_list = &profile_list;
                let next_index = &next_index;
                let results = &results;
                scope.spawn(move || {
                    throttle::background_current_thread();
                    loop {
                        let idx = next_index.fetch_add(1, Ordering::Relaxed);
                        let Some(profile) = profile_list.get(idx) else {
                            break;
                        };
                        let profile_report = compact_profile(profile, options, now);
                        if profile_report.reclaimed_bytes > 0
                            || profile_report.status == "skipped-busy-cargo-lock"
                        {
                            eprintln!(
                                "[compact] [{}] {} ({} units, {} caches, {} superseded .o, {})",
                                profile_report.status,
                                profile_report.profile.display(),
                                profile_report.units_removed,
                                profile_report.incremental_removed,
                                profile_report.superseded_object_files,
                                format_bytes(Some(profile_report.reclaimed_bytes))
                            );
                        }
                        results
                            .lock()
                            .expect("compact results lock poisoned")
                            .push(profile_report);
                    }
                });
            }
        });
    }

    let mut profiles = results.into_inner().expect("compact results lock poisoned");
    profiles.sort_by(|a, b| a.profile.cmp(&b.profile));

    let mut total_reclaimed_bytes = 0u64;
    let mut total_units_removed = 0usize;
    let mut total_incremental_removed = 0usize;
    let mut total_superseded_object_files = 0usize;
    let mut busy_profiles = 0usize;
    for p in &profiles {
        total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(p.reclaimed_bytes);
        total_units_removed += p.units_removed;
        total_incremental_removed += p.incremental_removed;
        total_superseded_object_files += p.superseded_object_files;
        if p.status == "skipped-busy-cargo-lock" {
            busy_profiles += 1;
        }
        errors.extend(p.errors.iter().cloned());
    }

    let report = CompactReport {
        root: root.to_path_buf(),
        mode: if options.clean {
            "compact-clean"
        } else {
            "compact-dry-run"
        },
        keep_units: options.keep_units,
        keep_toolchains: options.keep_toolchains,
        max_age_days: options.max_age_days,
        max_size_bytes: options.max_size_bytes,
        elapsed_ms: started.elapsed().as_millis(),
        profiles,
        outside_targets,
        total_reclaimed_bytes,
        total_units_removed,
        total_incremental_removed,
        total_superseded_object_files,
        busy_profiles,
        errors,
    };

    if json {
        print_json(&report);
    } else {
        print_human(&report);
    }

    if !report.errors.is_empty() {
        return Err(format!(
            "{} error(s) occurred during compaction; see the report above",
            report.errors.len()
        ));
    }
    Ok(())
}

fn print_human(report: &CompactReport) {
    println!("root: {}", report.root.display());
    println!("mode: {}", report.mode);
    println!(
        "policy: keep-units={}, keep-toolchains={}, max-age-days={}, max-size={}",
        report
            .keep_units
            .map_or_else(|| "unlimited".to_string(), |n| n.to_string()),
        report
            .keep_toolchains
            .map_or_else(|| "unlimited".to_string(), |n| n.to_string()),
        report
            .max_age_days
            .map_or_else(|| "none".to_string(), |d| d.to_string()),
        report
            .max_size_bytes
            .map_or_else(|| "none".to_string(), |b| format_bytes(Some(b))),
    );
    println!("profiles scanned: {}", report.profiles.len());
    for p in &report.profiles {
        println!(
            "  [{}] {} | units: {}/{} | inc-caches: {} | superseded .o: {} | bytes: {}",
            p.status,
            p.profile.display(),
            p.units_removed,
            p.units_total,
            p.incremental_removed,
            p.superseded_object_files,
            format_bytes(Some(p.reclaimed_bytes))
        );
    }
    if !report.outside_targets.is_empty() {
        println!("configured targets/build-dirs outside root (not compacted):");
        for path in &report.outside_targets {
            println!("  {} (run --compact on this path or ~)", path.display());
        }
    }
    println!(
        "summary: {} unit(s), {} incremental cache(s), {} superseded object file(s), {} {}",
        report.total_units_removed,
        report.total_incremental_removed,
        report.total_superseded_object_files,
        format_bytes(Some(report.total_reclaimed_bytes)),
        if report.mode == "compact-clean" {
            "reclaimed"
        } else {
            "reclaimable"
        }
    );
    if report.busy_profiles > 0 {
        println!(
            "busy profiles skipped (Cargo lock held): {}",
            report.busy_profiles
        );
    }
    if !report.errors.is_empty() {
        println!("errors: {}", report.errors.len());
        for err in &report.errors {
            println!("  {err}");
        }
    }
}

fn print_json(report: &CompactReport) {
    println!("{{");
    println!(
        "  \"root\": {},",
        json_string(&report.root.display().to_string())
    );
    println!("  \"mode\": {},", json_string(report.mode));
    println!(
        "  \"keep_units\": {},",
        report
            .keep_units
            .map_or_else(|| "null".to_string(), |n| n.to_string())
    );
    println!(
        "  \"keep_toolchains\": {},",
        report
            .keep_toolchains
            .map_or_else(|| "null".to_string(), |n| n.to_string())
    );
    println!(
        "  \"max_age_days\": {},",
        report
            .max_age_days
            .map_or_else(|| "null".to_string(), |d| d.to_string())
    );
    println!(
        "  \"max_size_bytes\": {},",
        report
            .max_size_bytes
            .map_or_else(|| "null".to_string(), |b| b.to_string())
    );
    println!("  \"elapsed_ms\": {},", report.elapsed_ms);
    println!("  \"reclaimed_bytes\": {},", report.total_reclaimed_bytes);
    println!("  \"units_removed\": {},", report.total_units_removed);
    println!(
        "  \"incremental_removed\": {},",
        report.total_incremental_removed
    );
    println!(
        "  \"superseded_object_files\": {},",
        report.total_superseded_object_files
    );
    println!("  \"busy_profiles\": {},", report.busy_profiles);
    println!("  \"profiles\": [");
    for (idx, p) in report.profiles.iter().enumerate() {
        let comma = if idx + 1 == report.profiles.len() {
            ""
        } else {
            ","
        };
        println!(
            "    {{\"profile\":{},\"status\":{},\"units_total\":{},\"units_removed\":{},\"stale_rustc_units\":{},\"excess_hash_units\":{},\"aged_units\":{},\"size_capped_units\":{},\"incremental_removed\":{},\"superseded_object_files\":{},\"reclaimed_bytes\":{},\"unit_reclaimed_bytes\":{},\"incremental_reclaimed_bytes\":{},\"superseded_object_bytes\":{}}}{}",
            json_string(&p.profile.display().to_string()),
            json_string(&p.status),
            p.units_total,
            p.units_removed,
            p.stale_rustc_units,
            p.excess_hash_units,
            p.aged_units,
            p.size_capped_units,
            p.incremental_removed,
            p.superseded_object_files,
            p.reclaimed_bytes,
            p.unit_reclaimed_bytes,
            p.incremental_reclaimed_bytes,
            p.superseded_object_bytes,
            comma
        );
    }
    println!("  ],");
    println!("  \"outside_targets\": [");
    for (idx, path) in report.outside_targets.iter().enumerate() {
        let comma = if idx + 1 == report.outside_targets.len() {
            ""
        } else {
            ","
        };
        println!("    {}{}", json_string(&path.display().to_string()), comma);
    }
    println!("  ],");
    println!("  \"errors\": [");
    for (idx, err) in report.errors.iter().enumerate() {
        let comma = if idx + 1 == report.errors.len() {
            ""
        } else {
            ","
        };
        println!("    {}{}", json_string(err), comma);
    }
    println!("  ]");
    println!("}}");
}

/// Parses human durations like `30m`, `24h`, `7d`, or `60s` into a `Duration`.
pub fn parse_duration(value: &str) -> Result<Duration, String> {
    let invalid = || {
        format!(
            "invalid duration {value:?}; expected a positive number with unit s, m, h, or d (e.g. 30m, 24h, 7d)"
        )
    };
    let trimmed = value.trim();
    if trimmed.len() < 2 {
        return Err(invalid());
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let amount: u64 = num_str.parse().map_err(|_| invalid())?;
    if amount == 0 {
        return Err(invalid());
    }
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => SECONDS_PER_DAY,
        _ => return Err(invalid()),
    };
    Ok(Duration::from_secs(amount.saturating_mul(multiplier)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process;
    use std::time::UNIX_EPOCH;

    struct TempDir {
        path: PathBuf,
    }

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    impl TempDir {
        fn new() -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("rac-compact-test-{}-{ts}-{seq}", process::id()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    #[cfg(unix)]
    fn set_mtime(path: &Path, secs: i64) {
        extern "C" {
            fn utimes(path: *const std::ffi::c_char, times: *const [i64; 4]) -> i32;
        }
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let times = [secs, 0, secs, 0];
        // SAFETY: valid C string and two timeval structs (tv_sec, tv_usec).
        let rc = unsafe { utimes(c_path.as_ptr(), &times) };
        assert_eq!(rc, 0, "utimes failed on {}", path.display());
    }

    #[allow(clippy::too_many_arguments)]
    fn make_split_unit(
        profile: &Path,
        pkg: &str,
        hash: &str,
        target_name: &str,
        fp_hash: u64,
        rustc: u64,
        deps: &[u64],
        payload_len: usize,
        mtime_secs: i64,
    ) -> PathBuf {
        let unit_dir = profile.join("build").join(pkg).join(hash);
        let fp_dir = unit_dir.join("fingerprint");
        let out_dir = unit_dir.join("out");
        fs::create_dir_all(&fp_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let le_hex: String = fp_hash
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        write_file(&fp_dir.join(target_name), le_hex.as_bytes());
        let deps_json: Vec<String> = deps
            .iter()
            .map(|d| format!("[1,\"dep\",false,{d}]"))
            .collect();
        let json = format!(
            r#"{{"rustc":{rustc},"features":"[\"rustc\":999]","deps":[{}]}}"#,
            deps_json.join(",")
        );
        write_file(&fp_dir.join(format!("{target_name}.json")), json.as_bytes());
        let ts_file = fp_dir.join("invoked.timestamp");
        write_file(&ts_file, b"");
        if payload_len > 0 {
            write_file(
                &out_dir.join(format!("lib{pkg}.rlib")),
                &vec![0xab; payload_len],
            );
        }
        #[cfg(unix)]
        set_mtime(&ts_file, mtime_secs);
        unit_dir
    }

    #[test]
    fn parses_fingerprint_json_without_false_matches_in_strings() {
        let raw = br#"{"rustc":13383937098559836816,"features":"[\"rustc\":123,\"deps\":[[99]]]","deps":[[5037372466785579007,"itoa",false,15541884597229483439],[1,"old",2]],"local":[{"CheckDepInfo":{"dep_info":"x"}}]}"#;
        let (rustc, deps) = parse_fingerprint_json(raw);
        assert_eq!(rustc, Some(13383937098559836816));
        assert_eq!(deps, vec![15541884597229483439, 2]);
    }

    #[test]
    fn parses_object_names_and_durations() {
        let obj = ObjectName::parse(
            "interservice_auth_acl-e4c1a506372ea682.015r8h1lmauzpexznrduq4htx.1r91wwb.rcgu.o",
        )
        .unwrap();
        assert_eq!(obj.unit_hash.as_deref(), Some("e4c1a506372ea682"));
        assert_eq!(obj.invocation, "1r91wwb");
        assert!(ObjectName::parse("demo.cgu.0abc.rcgu.dwo").is_some());
        assert!(ObjectName::parse("libdemo-0123456789abcdef.rlib").is_none());
        assert!(ObjectName::parse("demo.cgu.rcgu.o").is_none());

        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("24h").unwrap(), Duration::from_secs(86400));
        assert_eq!(
            parse_duration("7d").unwrap(),
            Duration::from_secs(7 * 86400)
        );
        assert!(parse_duration("0h").is_err());
        assert!(parse_duration("7").is_err());
    }

    #[test]
    fn cargo_locks_skip_busy_profiles_and_create_missing_peer_locks() {
        let tmp = TempDir::new();
        let profile = tmp.path.join("debug");
        fs::create_dir_all(profile.join("build")).unwrap();
        write_file(&profile.join(".cargo-lock"), b"");

        let external = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(profile.join(".cargo-build-lock"))
            .unwrap();
        external.lock().unwrap();
        assert!(try_lock_profile(&profile).unwrap().is_none());
        drop(external);

        let held = try_lock_profile(&profile)
            .unwrap()
            .expect("locks should succeed once Cargo releases");
        for name in CARGO_LOCKS {
            let probe = OpenOptions::new()
                .read(true)
                .write(true)
                .open(profile.join(name))
                .unwrap();
            assert!(matches!(probe.try_lock(), Err(TryLockError::WouldBlock)));
        }
        drop(held);
    }

    #[cfg(unix)]
    #[test]
    fn compact_prunes_superseded_objects_stale_rustc_excess_hashes_and_extra_caches_while_protecting_deps(
    ) {
        let tmp = TempDir::new();
        let profile = tmp.path.join("debug");
        write_file(&profile.join(".cargo-build-lock"), b"");
        let now_secs = 1_800_000_000i64;
        let now = UNIX_EPOCH + Duration::from_secs(now_secs as u64);

        // Stale toolchain unit (rustc=1) + dependent built on it.
        let stale_dep = make_split_unit(
            &profile,
            "itoa",
            "0000000000000001",
            "lib-itoa",
            101,
            1,
            &[],
            8192,
            now_secs - 5000,
        );
        // Active toolchain (rustc=2): app has 3 hashes; newest 2 (app_new, app_mid) kept under keep_units=2.
        // serde has 3 hashes; dep_for_mid is older than 2 other serde hashes, but app_mid depends on it -> MUST BE KEPT!
        let serde_for_mid = make_split_unit(
            &profile,
            "serde",
            "0000000000000010",
            "lib-serde",
            201,
            2,
            &[],
            8192,
            now_secs - 4000,
        );
        let serde_unused = make_split_unit(
            &profile,
            "serde",
            "0000000000000011",
            "lib-serde",
            202,
            2,
            &[],
            8192,
            now_secs - 3500,
        );
        let serde_for_new = make_split_unit(
            &profile,
            "serde",
            "0000000000000012",
            "lib-serde",
            203,
            2,
            &[],
            8192,
            now_secs - 3000,
        );
        let app_old = make_split_unit(
            &profile,
            "app",
            "0000000000000020",
            "lib-app",
            301,
            2,
            &[202],
            16384,
            now_secs - 3400,
        );
        let app_mid = make_split_unit(
            &profile,
            "app",
            "0000000000000021",
            "lib-app",
            302,
            2,
            &[201],
            16384,
            now_secs - 200,
        );
        let app_new = make_split_unit(
            &profile,
            "app",
            "0000000000000022",
            "lib-app",
            303,
            2,
            &[203],
            16384,
            now_secs - 10,
        );

        // Superseded .rcgu.o files in app_new (including a reused hardlinked CGU).
        let out_new = app_new.join("out");
        let old_o = out_new.join("app-0000000000000022.cgu0.oldinv.rcgu.o");
        let shared_old_o = out_new.join("app-0000000000000022.cgu1.oldinv.rcgu.o");
        let shared_new_o = out_new.join("app-0000000000000022.cgu1.newinv.rcgu.o");
        let fresh_new_o = out_new.join("app-0000000000000022.cgu0.newinv.rcgu.o");
        write_file(&old_o, &vec![1u8; 32 * 1024]);
        write_file(&shared_old_o, &vec![2u8; 32 * 1024]);
        fs::hard_link(&shared_old_o, &shared_new_o).unwrap();
        write_file(&fresh_new_o, &vec![3u8; 32 * 1024]);
        set_mtime(&old_o, now_secs - 500);
        set_mtime(&shared_old_o, now_secs - 500);
        set_mtime(&fresh_new_o, now_secs - 5);

        // Incremental caches: 3 for `app` (2 units left -> drop oldest 1) + 1 for removed `itoa`.
        let inc_app_old = profile.join("incremental/app-1old");
        let inc_app_mid = profile.join("incremental/app-2mid");
        let inc_app_new = profile.join("incremental/app-3new");
        let inc_itoa = profile.join("incremental/itoa-1gone");
        for (dir, ts) in [
            (&inc_app_old, now_secs - 3000),
            (&inc_app_mid, now_secs - 200),
            (&inc_app_new, now_secs - 10),
            (&inc_itoa, now_secs - 5000),
        ] {
            write_file(&dir.join("cache.bin"), &vec![9u8; 8192]);
            set_mtime(dir, ts);
        }

        let opts = CompactOptions {
            clean: false,
            keep_units: Some(2),
            keep_toolchains: Some(1),
            max_age_days: None,
            max_size_bytes: None,
        };
        let dry = compact_profile(&profile, &opts, now);
        assert_eq!(dry.status, "planned-compact");
        assert_eq!(dry.stale_rustc_units, 1);
        assert_eq!(dry.excess_hash_units, 2); // app_old + serde_unused
        assert_eq!(dry.incremental_removed, 2); // inc_app_old + inc_itoa
        assert_eq!(dry.superseded_object_files, 2); // old_o + shared_old_o
                                                    // Everything still exists after dry-run.
        assert!(stale_dep.exists() && app_old.exists() && old_o.exists());

        let applied = compact_profile(
            &profile,
            &CompactOptions {
                clean: true,
                ..opts
            },
            now,
        );
        assert_eq!(applied.status, "compacted", "{:?}", applied.errors);
        assert!(!stale_dep.exists());
        assert!(!app_old.exists());
        assert!(!serde_unused.exists());
        // Transitive dependency of kept app_mid MUST survive even though serde had 3 hashes!
        assert!(serde_for_mid.exists());
        assert!(serde_for_new.exists());
        assert!(app_mid.exists());
        assert!(app_new.exists());
        // Superseded .rcgu.o removed, current set + hardlinked CGU survive.
        assert!(!old_o.exists());
        assert!(!shared_old_o.exists());
        assert!(shared_new_o.exists());
        assert!(fresh_new_o.exists());
        // Incremental caches trimmed to kept unit counts.
        assert!(!inc_app_old.exists());
        assert!(!inc_itoa.exists());
        assert!(inc_app_mid.exists());
        assert!(inc_app_new.exists());
        assert!(!profile.join(TRASH_DIR_NAME).exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_profile_directories_and_unit_out() {
        let tmp = TempDir::new();
        let victim = tmp.path.join("victim");
        write_file(&victim.join("app.cgu.0aaa.rcgu.o"), b"old");
        write_file(&victim.join("app.cgu.0bbb.rcgu.o"), b"new");

        let profile = tmp.path.join("debug");
        write_file(&profile.join(".cargo-build-lock"), b"");
        std::os::unix::fs::symlink(&victim, profile.join("incremental")).unwrap();

        let report = compact_profile(
            &profile,
            &CompactOptions {
                clean: true,
                ..Default::default()
            },
            SystemTime::now(),
        );
        assert_eq!(report.status, "error");
        assert!(victim.join("app.cgu.0aaa.rcgu.o").exists());
    }

    #[cfg(unix)]
    #[test]
    fn compact_protects_three_dep_hashes_used_by_different_kept_targets() {
        let tmp = TempDir::new();
        let profile = tmp.path.join("debug");
        write_file(&profile.join(".cargo-build-lock"), b"");
        let now_secs = 1_800_000_000i64;
        let now = UNIX_EPOCH + Duration::from_secs(now_secs as u64);

        // 3 distinct hashes of `serde`, each required by a different kept target.
        let s1 = make_split_unit(
            &profile,
            "serde",
            "0000000000000001",
            "lib-serde",
            11,
            2,
            &[],
            4096,
            now_secs - 900,
        );
        let s2 = make_split_unit(
            &profile,
            "serde",
            "0000000000000002",
            "lib-serde",
            12,
            2,
            &[],
            4096,
            now_secs - 800,
        );
        let s3 = make_split_unit(
            &profile,
            "serde",
            "0000000000000003",
            "lib-serde",
            13,
            2,
            &[],
            4096,
            now_secs - 700,
        );
        let _lib = make_split_unit(
            &profile,
            "app",
            "0000000000000011",
            "lib-app",
            21,
            2,
            &[11],
            4096,
            now_secs - 300,
        );
        let _bin = make_split_unit(
            &profile,
            "app",
            "0000000000000012",
            "bin-app",
            22,
            2,
            &[12],
            4096,
            now_secs - 200,
        );
        let _test = make_split_unit(
            &profile,
            "app",
            "0000000000000013",
            "test-lib-app",
            23,
            2,
            &[13],
            4096,
            now_secs - 10,
        );

        let report = compact_profile(
            &profile,
            &CompactOptions {
                clean: true,
                keep_units: Some(1),
                keep_toolchains: Some(1),
                max_age_days: None,
                max_size_bytes: None,
            },
            now,
        );
        assert_eq!(report.status, "already-compact");
        assert_eq!(report.units_removed, 0);
        assert!(s1.exists() && s2.exists() && s3.exists());
    }

    #[cfg(unix)]
    #[test]
    fn compact_respects_max_age_and_max_size_while_keeping_latest_build_and_deps() {
        let tmp = TempDir::new();
        let profile = tmp.path.join("debug");
        write_file(&profile.join(".cargo-build-lock"), b"");
        let now_secs = 1_800_000_000i64;
        let now = UNIX_EPOCH + Duration::from_secs(now_secs as u64);

        // Cold dependency built 30d ago, STILL depended on by latest build (10s ago) -> MUST survive!
        let live_dep = make_split_unit(
            &profile,
            "dep",
            "0000000000000001",
            "lib-dep",
            50,
            2,
            &[],
            32 * 1024,
            now_secs - 30 * 86_400,
        );
        let latest = make_split_unit(
            &profile,
            "app",
            "0000000000000002",
            "bin-app",
            51,
            2,
            &[50],
            32 * 1024,
            now_secs - 10,
        );
        // Unreferenced old example (20d ago) -> evicted by max_age=7.
        let old_example = make_split_unit(
            &profile,
            "app",
            "0000000000000003",
            "example-old",
            52,
            2,
            &[],
            64 * 1024,
            now_secs - 20 * 86_400,
        );
        // Medium-aged example (2d ago, large) -> evicted by max_size cap.
        let mid_example = make_split_unit(
            &profile,
            "app",
            "0000000000000004",
            "example-mid",
            53,
            2,
            &[],
            128 * 1024,
            now_secs - 2 * 86_400,
        );

        let report = compact_profile(
            &profile,
            &CompactOptions {
                clean: true,
                keep_units: Some(5),
                keep_toolchains: Some(1),
                max_age_days: Some(7),
                max_size_bytes: Some(96 * 1024),
            },
            now,
        );
        assert_eq!(report.status, "compacted", "{:?}", report.errors);
        assert_eq!(report.aged_units, 1);
        assert_eq!(report.size_capped_units, 1);
        assert!(
            live_dep.exists(),
            "cold dep referenced by latest build must be kept"
        );
        assert!(latest.exists(), "latest build must never be evicted");
        assert!(!old_example.exists());
        assert!(!mid_example.exists());
    }

    #[cfg(unix)]
    #[test]
    fn compact_supports_flat_layout_units_and_superseded_objects() {
        let tmp = TempDir::new();
        let profile = tmp.path.join("debug");
        write_file(&profile.join(".cargo-lock"), b"");
        let now_secs = 1_800_000_000i64;
        let now = UNIX_EPOCH + Duration::from_secs(now_secs as u64);

        // Two flat units for `demo`: old_hash (evicted under keep_units=1) and new_hash (kept).
        let old_hash = "00000000000000aa";
        let new_hash = "00000000000000bb";
        for (hash, fp_hash, ts) in [
            (old_hash, 701u64, now_secs - 500),
            (new_hash, 702u64, now_secs - 10),
        ] {
            let fp_dir = profile.join(".fingerprint").join(format!("demo-{hash}"));
            let le_hex: String = fp_hash
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            write_file(&fp_dir.join("lib-demo"), le_hex.as_bytes());
            write_file(&fp_dir.join("lib-demo.json"), br#"{"rustc":2,"deps":[]}"#);
            let inv = fp_dir.join("invoked.timestamp");
            write_file(&inv, b"");
            set_mtime(&inv, ts);
            write_file(
                &profile.join("deps").join(format!("libdemo-{hash}.rlib")),
                &vec![5u8; 16384],
            );
        }
        let old_o = profile
            .join("deps")
            .join(format!("demo-{new_hash}.cgu0.oldinv.rcgu.o"));
        let new_o = profile
            .join("deps")
            .join(format!("demo-{new_hash}.cgu0.newinv.rcgu.o"));
        write_file(&old_o, &vec![1u8; 16384]);
        write_file(&new_o, &vec![2u8; 16384]);
        set_mtime(&old_o, now_secs - 400);
        set_mtime(&new_o, now_secs - 5);

        let report = compact_profile(
            &profile,
            &CompactOptions {
                clean: true,
                keep_units: Some(1),
                keep_toolchains: Some(1),
                max_age_days: None,
                max_size_bytes: None,
            },
            now,
        );
        assert_eq!(report.status, "compacted", "{:?}", report.errors);
        assert_eq!(report.units_removed, 1);
        assert_eq!(report.superseded_object_files, 1);
        assert!(!profile
            .join(".fingerprint")
            .join(format!("demo-{old_hash}"))
            .exists());
        assert!(!profile
            .join("deps")
            .join(format!("libdemo-{old_hash}.rlib"))
            .exists());
        assert!(profile
            .join("deps")
            .join(format!("libdemo-{new_hash}.rlib"))
            .exists());
        assert!(!old_o.exists());
        assert!(new_o.exists());
    }
}
