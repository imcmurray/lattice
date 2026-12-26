//! Subprocess tests of the `lattice-net` binary. Each child has its own store
//! directory, the age backend and a fixed passphrase. No network is used.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use lattice::identity::storage::IdentityStore;
use lattice::prelude::*;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "lattice-net-cli-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn is_empty(&self) -> bool {
        std::fs::read_dir(&self.0).unwrap().next().is_none()
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_lattice-net"))
            .args(args)
            .env("LATTICE_DIR", &self.0)
            .env("LATTICE_STORAGE", "age")
            .env("LATTICE_PASSPHRASE", "correct horse battery staple")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The child may exit without reading.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        child.wait_with_output().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn assert_all_prefixed(stderr: &str) {
    for l in stderr.lines().filter(|l| !l.is_empty()) {
        assert!(l.starts_with("[lattice-net]"), "unprefixed: {l:?}");
    }
}

fn assert_no_phrase(o: &Output, phrase: &str) {
    let all = text(&o.stdout) + &text(&o.stderr);
    assert!(!all.contains(phrase), "phrase was printed");
    let words: Vec<&str> = phrase.split_whitespace().collect();
    for w in words.windows(3) {
        assert!(
            !all.contains(&w.join(" ")),
            "part of the phrase was printed"
        );
    }
}

#[test]
fn refusal_is_one_prefixed_line() {
    let d = Dir::new();
    let o = d.run(&["show-recovery-phrase"], "");
    assert_eq!(o.status.code(), Some(1));
    let err = text(&o.stderr);
    assert_eq!(err.lines().filter(|l| !l.is_empty()).count(), 1, "{err}");
    assert!(err.contains("--i-understand"), "{err}");
    assert_all_prefixed(&err);
}

#[test]
fn import_root_from_a_pipe_does_not_print_the_phrase() {
    let key = Keypair::generate(CryptoSuite::Hybrid).unwrap();
    let phrase = key.mnemonic().to_string();
    for input in [
        format!("{phrase}\n"),
        format!("  {phrase}  \r\n"),
        format!("{phrase}\nsecond line\n"),
    ] {
        let d = Dir::new();
        let o = d.run(&["import-root"], &input);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert!(text(&o.stdout).contains(&key.peer_id().fingerprint().to_string()));
        assert_no_phrase(&o, &phrase);
    }
}

#[test]
fn import_root_rejects_bad_input_and_writes_nothing() {
    let key = Keypair::generate(CryptoSuite::Hybrid).unwrap();
    let phrase = key.mnemonic().to_string();
    let too_long = format!("{phrase} {}\n", "a".repeat(5000));
    for input in [
        String::new(),
        "\n".to_string(),
        too_long,
        format!("{phrase} zzzz\n"),
    ] {
        let d = Dir::new();
        let o = d.run(&["import-root"], &input);
        assert_eq!(o.status.code(), Some(1));
        assert_all_prefixed(&text(&o.stderr));
        assert_no_phrase(&o, &phrase);
        assert!(d.is_empty(), "something was written");
    }
}

/// Startup loads oldest first, keeps `known_peers` roots, and removes from
/// disk what it evicted while loading.
#[test]
fn startup_trims_an_over_full_peer_cache_on_disk() {
    const CAP: usize = 256;
    let d = Dir::new();
    let peers = d.0.join("peers");
    std::fs::create_dir_all(&peers).unwrap();
    let files: Vec<PathBuf> = (0..CAP + 1)
        .map(|i| {
            let k = Keypair::generate(CryptoSuite::Classical).unwrap();
            let list = k.revoke_devices(1, 1, &[]).unwrap();
            let path = peers.join(format!("{}.rev", k.peer_id()));
            std::fs::write(&path, list.to_bytes()).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(1_000 + i as u64))
                .unwrap();
            if i == 0 {
                IdentityStore::with_dir(d.0.clone())
                    .add_known_peer(&k.peer_id())
                    .unwrap();
            }
            path
        })
        .collect();

    let o = d.run(&["whoami"], "");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(files[0].exists(), "the known root's list was removed");
    assert!(
        !files[1].exists(),
        "the oldest stranger's list is still there"
    );
    assert!(files[2..].iter().all(|p| p.exists()));
}

#[test]
fn store_warnings_are_prefixed() {
    let d = Dir::new();
    std::fs::write(d.0.join("known_peers"), b"junk\x1b[2J").unwrap();
    let o = d.run(&["whoami"], "");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let err = text(&o.stderr);
    assert!(err.contains("known_peers"), "{err}");
    assert!(!err.contains('\x1b'));
    assert_all_prefixed(&err);
}
