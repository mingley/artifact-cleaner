#![cfg(unix)]

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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
            "rust-artifact-cleaner-cli-test-{}-{timestamp}-{sequence}",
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

fn create_crate(root: &Path, name: &str) -> PathBuf {
    let crate_root = root.join(name);
    write_file(
        &crate_root.join("Cargo.toml"),
        format!("[package]\nname = {name:?}\nversion = \"0.1.0\"\nedition = \"2021\"\n").as_bytes(),
    );
    write_file(&crate_root.join("target/.rustc_info.json"), b"fixture");
    write_file(&crate_root.join("target/debug/deps/artifact"), b"fixture");
    crate_root
}

fn create_fake_cargo(root: &Path) -> PathBuf {
    let fake_cargo = root.join("bin/cargo");
    write_file(
        &fake_cargo,
        br#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CARGO_LOG"
target=''
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--target-dir" ]; then
    shift
    target="$1"
  fi
  shift
done
printf 'fake stdout begin\n'
printf 'fake stderr begin\n' >&2
/bin/sleep "${FAKE_CARGO_SLEEP:-0}"
if [ "${FAKE_CARGO_FAIL:-0}" = "1" ]; then
  printf 'fake stderr failed\n' >&2
  exit 42
fi
/bin/rm -rf "$target"
printf 'fake stdout done\n'
printf 'fake stderr done\n' >&2
"#,
    );
    let mut permissions = fs::metadata(&fake_cargo)
        .expect("read fake cargo metadata")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&fake_cargo, permissions).expect("make fake cargo executable");
    fake_cargo
}

fn path_with_fake_cargo(root: &Path) -> String {
    let current_path = env::var_os("PATH").unwrap_or_default();
    format!(
        "{}:{}",
        root.join("bin").display(),
        current_path.to_string_lossy()
    )
}

#[test]
fn streams_parallel_child_output_before_completion_and_keeps_json_clean() {
    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let first = create_crate(&root, "crate_a");
    let second = create_crate(&root, "crate_b");
    create_fake_cargo(&fixture.path);
    let cargo_log = fixture.path.join("cargo.log");

    let mut child = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([
            root.as_os_str(),
            "--clean".as_ref(),
            "--jobs".as_ref(),
            "2".as_ref(),
            "--json".as_ref(),
        ])
        .env("PATH", path_with_fake_cargo(&fixture.path))
        .env("FAKE_CARGO_LOG", &cargo_log)
        .env("FAKE_CARGO_SLEEP", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start cleaner");

    let mut stderr = BufReader::new(child.stderr.take().expect("capture cleaner stderr"));
    let mut stderr_text = String::new();
    let mut saw_live_child_output = false;
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).expect("read cleaner stderr") == 0 {
            break;
        }
        stderr_text.push_str(&line);
        if line.contains("cargo:stdout fake stdout begin") {
            assert!(
                child.try_wait().expect("check cleaner status").is_none(),
                "child output was buffered until the cleaner exited"
            );
            saw_live_child_output = true;
            break;
        }
    }
    assert!(saw_live_child_output);
    stderr
        .read_to_string(&mut stderr_text)
        .expect("drain cleaner stderr");

    let mut stdout_text = String::new();
    child
        .stdout
        .take()
        .expect("capture cleaner stdout")
        .read_to_string(&mut stdout_text)
        .expect("read cleaner stdout");
    let status = child.wait().expect("wait for cleaner");
    assert!(status.success(), "{stderr_text}");

    assert_eq!(stderr_text.matches(" starting cargo clean ").count(), 2);
    assert!(stderr_text.contains("cargo:stdout fake stdout begin"));
    assert!(stderr_text.contains("cargo:stderr fake stderr begin"));
    assert!(
        stderr_text
            .rfind(" starting cargo clean ")
            .expect("last start")
            < stderr_text
                .find(" finished with cleaned")
                .expect("first finish")
    );
    assert!(stdout_text.starts_with("{\n"));
    assert!(stdout_text.contains("\"jobs\": 2"));
    assert!(stdout_text.contains("\"status\":\"cleaned\""));
    assert!(!stdout_text.contains("[clean"));
    assert!(!stdout_text.contains("fake stdout"));
    assert!(!first.join("target").exists());
    assert!(!second.join("target").exists());

    let cargo_invocations = fs::read_to_string(cargo_log).expect("read cargo invocation log");
    assert_eq!(cargo_invocations.lines().count(), 2);
    for invocation in cargo_invocations.lines() {
        assert!(invocation.contains("clean --manifest-path"));
        assert!(invocation.contains("--target-dir"));
    }
}

#[test]
fn reports_streamed_child_failure_in_json_and_exit_status() {
    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let crate_root = create_crate(&root, "crate_failure");
    create_fake_cargo(&fixture.path);

    let output = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--clean".as_ref(), "--json".as_ref()])
        .env("PATH", path_with_fake_cargo(&fixture.path))
        .env("FAKE_CARGO_LOG", fixture.path.join("cargo.log"))
        .env("FAKE_CARGO_FAIL", "1")
        .output()
        .expect("run cleaner");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(!output.status.success());
    assert!(stdout.starts_with("{\n"));
    assert!(stdout.contains("\"status\":\"cargo-failed-42\""));
    assert!(stdout.contains("cargo clean failed"));
    assert!(!stdout.contains("fake stdout"));
    assert!(stderr.contains("cargo:stdout fake stdout begin"));
    assert!(stderr.contains("cargo:stderr fake stderr failed"));
    assert!(crate_root.join("target").exists());
}

#[test]
fn cleans_nested_and_top_level_logs_by_default_under_clean() {
    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let nested_log = root.join("logs/svc/svc.log.2026-04-20");
    let general_log = root.join("app.log");
    write_file(&nested_log, b"sample service log content");
    write_file(&general_log, b"sample general log content");

    let output = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--clean".as_ref(), "--json".as_ref()])
        .output()
        .expect("run cleaner with default clean");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("\"removed_log_files\": 2"));
    assert!(!nested_log.exists());
    assert!(!general_log.exists());
}

#[test]
fn clean_preserves_git_tracked_logs_and_reports_them() {
    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let repository = root.join("repo");
    let tracked_log = repository.join("tests/fixtures/expected.log");
    let untracked_log = repository.join("run.log");
    write_file(&tracked_log, b"tracked fixture");
    write_file(&untracked_log, b"generated output");
    for args in [
        &["init", "--quiet"][..],
        &["add", "-f", "tests/fixtures/expected.log"][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repository)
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

    let output = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--clean".as_ref(), "--json".as_ref()])
        .output()
        .expect("run cleaner");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("\"removed_log_files\": 1"));
    assert!(stdout.contains("\"skipped_tracked_files\": 1"));
    assert!(tracked_log.exists());
    assert!(!untracked_log.exists());
}

#[test]
fn cleans_split_build_dir_and_custom_targets_while_preserving_cargo_registry() {
    let fixture = TempDir::new();
    let root = fixture.path.join("home");
    let tag = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n";

    // Workspace target with only CACHEDIR.TAG + .cargo-lock (Cargo build.build-dir layout)
    let ws = root.join("dev/app");
    write_file(
        &ws.join("Cargo.toml"),
        b"[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("target/CACHEDIR.TAG"), tag);
    write_file(&ws.join("target/debug/.cargo-lock"), b"");

    // Shared Cargo build-dir entry under .cargo/build/<2>/<14>
    let build_dir = root.join(".cargo/build/ab/0123456789abcd");
    write_file(&build_dir.join("CACHEDIR.TAG"), tag);
    write_file(&build_dir.join("debug/.cargo-build-lock"), b"");
    write_file(&build_dir.join("debug/build/pkg/out/artifact.o"), b"0123456789");

    // Custom-named orphan target dir
    let custom = root.join("scratch/my-target");
    write_file(&custom.join("CACHEDIR.TAG"), tag);
    write_file(&custom.join(".rustc_info.json"), b"{}");

    // Protected Cargo registry cache (also has CACHEDIR.TAG)
    let registry_file = root.join(".cargo/registry/src/crate-1.0/test.profraw");
    write_file(&root.join(".cargo/registry/CACHEDIR.TAG"), tag);
    write_file(&registry_file, b"keep");

    create_fake_cargo(&fixture.path);

    let output = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--clean".as_ref(), "--json".as_ref()])
        .env("PATH", path_with_fake_cargo(&fixture.path))
        .env("FAKE_CARGO_LOG", fixture.path.join("cargo.log"))
        .env("CARGO_HOME", root.join(".cargo"))
        .output()
        .expect("run cleaner");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(output.status.success(), "stderr: {stderr}\nstdout: {stdout}");
    assert!(!ws.join("target").exists());
    assert!(!build_dir.exists());
    assert!(!custom.exists());
    assert!(registry_file.exists(), "must never touch .cargo/registry");
    assert!(stdout.contains("\"status\":\"cleaned\""));
    assert!(stdout.contains("\"status\":\"orphan-removed\""));
}

#[test]
fn stale_worktrees_prunes_clean_merged_and_keeps_dirty() {
    let fixture = TempDir::new();
    let dev = fixture.path.join("dev");
    let repo = dev.join("sample");
    let wt_parent = dev.join("sample.worktrees");
    let merged_wt = wt_parent.join("done-branch");
    let dirty_wt = wt_parent.join("wip-branch");
    write_file(&repo.join("README.md"), b"hello\n");

    let run_git = |dir: &Path, args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&repo, &["init", "-b", "main", "--quiet"]);
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "--quiet", "-m", "init"]);
    fs::create_dir_all(&wt_parent).unwrap();
    run_git(&repo, &["worktree", "add", "--quiet", "-b", "done-branch", merged_wt.to_str().unwrap(), "main"]);
    run_git(&repo, &["worktree", "add", "--quiet", "-b", "wip-branch", dirty_wt.to_str().unwrap(), "main"]);
    write_file(&dirty_wt.join("README.md"), b"uncommitted change\n");

    // Dry-run audit first
    let audit = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([
            fixture.path.as_os_str(),
            "--stale".as_ref(),
            "--only".as_ref(),
            "worktrees".as_ref(),
            "--skip-pr-check".as_ref(),
            "--json".as_ref(),
        ])
        .output()
        .expect("run stale audit");
    let audit_stdout = String::from_utf8(audit.stdout).unwrap();
    assert!(audit.status.success(), "{}", String::from_utf8_lossy(&audit.stderr));
    assert!(audit_stdout.contains("\"done-branch\"") || audit_stdout.contains("sample.worktrees/done-branch"));
    assert!(audit_stdout.contains("\"dirty\": 1"));
    assert!(merged_wt.exists());
    assert!(dirty_wt.exists());

    // Apply clean
    let clean = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([
            fixture.path.as_os_str(),
            "--stale".as_ref(),
            "--only".as_ref(),
            "worktrees".as_ref(),
            "--skip-pr-check".as_ref(),
            "--clean".as_ref(),
            "--json".as_ref(),
        ])
        .output()
        .expect("run stale clean");
    let clean_stdout = String::from_utf8(clean.stdout).unwrap();
    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));
    assert!(clean_stdout.contains("\"status\":\"removed\""));
    assert!(!merged_wt.exists(), "clean merged worktree should be removed");
    assert!(dirty_wt.exists(), "dirty worktree must be kept");
}

#[test]
fn clean_and_compact_skip_profiles_held_by_cargo_locks() {
    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let busy_crate = create_crate(&root, "busy_crate");
    let busy_lock_path = busy_crate.join("target/debug/.cargo-build-lock");
    write_file(&busy_lock_path, b"");
    let free_crate = create_crate(&root, "free_crate");

    let busy_orphan = root.join("orphan-build");
    write_file(
        &busy_orphan.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n# created by cargo\n",
    );
    write_file(&busy_orphan.join("debug/build/pkg/0123456789abcdef/out/a.rlib"), b"1234");
    let orphan_lock_path = busy_orphan.join("debug/.cargo-build-lock");
    write_file(&orphan_lock_path, b"");

    create_fake_cargo(&fixture.path);

    let lock_crate = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&busy_lock_path)
        .expect("open crate lock");
    lock_crate.lock().expect("lock crate profile");
    let lock_orphan = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&orphan_lock_path)
        .expect("open orphan lock");
    lock_orphan.lock().expect("lock orphan profile");

    // 1. `--compact --clean` skips both busy profiles.
    let compact = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--compact".as_ref(), "--clean".as_ref(), "--json".as_ref()])
        .output()
        .expect("run compact");
    let compact_stdout = String::from_utf8(compact.stdout).unwrap();
    assert!(compact.status.success(), "{}", String::from_utf8_lossy(&compact.stderr));
    assert!(compact_stdout.contains("\"busy_profiles\": 2"), "{compact_stdout}");
    assert!(compact_stdout.contains("\"status\":\"skipped-busy-cargo-lock\""));

    // 2. `--clean` skips busy crate & busy orphan while still cleaning free_crate.
    let clean = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([root.as_os_str(), "--clean".as_ref(), "--json".as_ref()])
        .env("PATH", path_with_fake_cargo(&fixture.path))
        .env("FAKE_CARGO_LOG", fixture.path.join("cargo.log"))
        .output()
        .expect("run clean");
    let clean_stdout = String::from_utf8(clean.stdout).unwrap();
    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));
    assert!(clean_stdout.contains("\"status\":\"skipped-busy-cargo-lock\""), "{clean_stdout}");
    assert!(busy_crate.join("target").exists(), "busy cargo target must not be deleted");
    assert!(busy_orphan.exists(), "busy orphan target must not be deleted");
    assert!(!free_crate.join("target").exists(), "unlocked target should be cleaned");

    drop(lock_crate);
    drop(lock_orphan);
}

#[test]
fn clean_keep_recent_skips_active_targets_and_cleans_old_ones() {
    extern "C" {
        fn utimes(path: *const std::ffi::c_char, times: *const [i64; 4]) -> i32;
    }
    let set_old_mtime = |path: &Path| {
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let old = 1_600_000_000i64;
        let times = [old, 0, old, 0];
        // SAFETY: valid C string and two timevals.
        assert_eq!(unsafe { utimes(c_path.as_ptr(), &times) }, 0);
    };

    let fixture = TempDir::new();
    let root = fixture.path.join("workspace");
    let recent = create_crate(&root, "recent_crate");
    write_file(&recent.join("target/debug/.cargo-build-lock"), b"");
    let stale = create_crate(&root, "stale_crate");
    let stale_lock = stale.join("target/debug/.cargo-build-lock");
    write_file(&stale_lock, b"");
    set_old_mtime(&stale_lock);

    create_fake_cargo(&fixture.path);
    let output = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([
            root.as_os_str(),
            "--clean".as_ref(),
            "--keep-recent=1h".as_ref(),
            "--json".as_ref(),
        ])
        .env("PATH", path_with_fake_cargo(&fixture.path))
        .env("FAKE_CARGO_LOG", fixture.path.join("cargo.log"))
        .output()
        .expect("run clean with keep-recent");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("\"status\":\"skipped-recent\""), "{stdout}");
    assert!(recent.join("target").exists(), "recent target must be kept");
    assert!(!stale.join("target").exists(), "stale target should be cleaned");
}

#[test]
fn compact_prunes_real_cargo_superseded_objects_without_triggering_rebuild() {
    let fixture = TempDir::new();
    let crate_dir = fixture.path.join("demo");
    let target_dir = fixture.path.join("target");
    let build_dir = fixture.path.join("build");
    write_file(
        &crate_dir.join("Cargo.toml"),
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &crate_dir.join("src/main.rs"),
        b"fn helper() -> i32 { 1 }\nfn main() { println!(\"{}\", helper()); }\n",
    );

    let run_cargo_build = || {
        Command::new("cargo")
            .args(["build", "--manifest-path"])
            .arg(crate_dir.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_BUILD_BUILD_DIR", &build_dir)
            .env("CARGO_INCREMENTAL", "1")
            .env("RUSTC_WRAPPER", "")
            .env("CARGO_BUILD_RUSTC_WRAPPER", "")
            .output()
            .expect("run real cargo build")
    };

    let first = run_cargo_build();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));

    // Wait >1s so the second rustc invocation has a strictly newer mtime than the first.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    write_file(
        &crate_dir.join("src/main.rs"),
        b"fn helper() -> i32 { 2 }\nfn main() { println!(\"{}\", helper()); }\n",
    );
    let second = run_cargo_build();
    assert!(second.status.success(), "{}", String::from_utf8_lossy(&second.stderr));

    // Compact the build directory in place.
    let compact = Command::new(env!("CARGO_BIN_EXE_rust-artifact-cleaner"))
        .args([
            build_dir.as_os_str(),
            "--compact".as_ref(),
            "--clean".as_ref(),
            "--json".as_ref(),
        ])
        .output()
        .expect("run compact on real cargo build-dir");
    let compact_stdout = String::from_utf8(compact.stdout).unwrap();
    assert!(compact.status.success(), "{}", String::from_utf8_lossy(&compact.stderr));
    assert!(compact_stdout.contains("\"mode\": \"compact-clean\""), "{compact_stdout}");
    // On macOS (split-debuginfo=unpacked default), the second incremental compile leaves
    // superseded `.rcgu.o` files that `--compact` reclaims.
    #[cfg(target_os = "macos")]
    {
        assert!(
            !compact_stdout.contains("\"superseded_object_files\": 0,"),
            "expected superseded macOS .rcgu.o files to be pruned: {compact_stdout}"
        );
        assert!(
            !compact_stdout.contains("\"reclaimed_bytes\": 0,"),
            "expected non-zero reclaimed bytes: {compact_stdout}"
        );
    }

    // Subsequent `cargo build` must be a complete no-op (nothing recompiled!).
    let third = run_cargo_build();
    let third_stderr = String::from_utf8_lossy(&third.stderr);
    assert!(third.status.success(), "{third_stderr}");
    assert!(
        !third_stderr.contains("Compiling"),
        "compaction must not force Cargo to recompile: {third_stderr}"
    );
}
