//! Dependency floor checks: lattice-transport must require and resolve an iroh
//! with the 1.5.0 security fixes, and no release-candidate dalek crate may be
//! in the lockfile. These check properties, not exact versions, so a later
//! compatible bump (iroh 1.6, dalek 3.0.x) keeps passing.
//!
//! Also: floors for the refreshed lockfile entries, the documented `deny.toml`
//! ignore, and the weekly supply-chain schedule in CI.

use std::fs;
use std::path::PathBuf;

fn read(name: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(name)).expect(name)
}

/// All `(name, version)` pairs in Cargo.lock.
fn lock_packages() -> Vec<(String, String)> {
    let lock = read("Cargo.lock");
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in lock.lines() {
        if let Some(n) = line.strip_prefix("name = \"") {
            name = Some(n.trim_end_matches('"').to_string());
        } else if let Some(v) = line.strip_prefix("version = \"") {
            if let Some(n) = name.take() {
                out.push((n, v.trim_end_matches('"').to_string()));
            }
        }
    }
    out
}

/// `(major, minor)` of a version or a caret requirement like "1.5" / "^1.5.2".
/// Panics with a clear message on anything else (e.g. a pre-release).
fn major_minor(v: &str) -> (u32, u32) {
    let v = v.trim_start_matches('^');
    let mut it = v.split('.').map(|p| {
        p.parse::<u32>()
            .unwrap_or_else(|_| panic!("not a plain numeric version: {v:?}"))
    });
    (it.next().unwrap(), it.next().unwrap_or(0))
}

#[test]
fn transport_manifest_requires_iroh_at_least_1_5() {
    let m = read("crates/lattice-transport/Cargo.toml");
    let line = m
        .lines()
        .find(|l| l.trim_start().starts_with("iroh = {"))
        .expect("lattice-transport must declare iroh");
    let req = line
        .split("version = \"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("iroh requirement must have a version");
    let (major, minor) = major_minor(req);
    assert!(
        major == 1 && minor >= 5,
        "iroh requirement must be >= 1.5 (security fixes), got {req:?}"
    );
}

#[test]
fn lock_resolves_iroh_at_least_1_5() {
    let pk = lock_packages();
    let irohs: Vec<_> = pk.iter().filter(|(n, _)| n == "iroh").collect();
    assert_eq!(irohs.len(), 1, "expected exactly one iroh: {irohs:?}");
    let (major, minor) = major_minor(&irohs[0].1);
    assert!(
        major == 1 && minor >= 5,
        "iroh must resolve to >= 1.5.0, got {}",
        irohs[0].1
    );
}

fn versions(name: &str) -> Vec<String> {
    lock_packages()
        .into_iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v)
        .collect()
}

#[test]
fn lock_has_one_curve25519_dalek_5_at_5_1_or_later() {
    let v5: Vec<_> = versions("curve25519-dalek")
        .into_iter()
        .filter(|v| v.starts_with("5."))
        .collect();
    assert_eq!(v5.len(), 1, "expected one curve25519-dalek 5.x: {v5:?}");
    assert!(
        major_minor(&v5[0]).1 >= 1,
        "curve25519-dalek 5.x must be 5.1.0 or later, got {}",
        v5[0]
    );
}

#[test]
fn lock_has_no_yanked_serde_or_pin_project_lite() {
    let mut bad = Vec::new();
    for (name, yanked) in [
        ("serde", "1.0.229"),
        ("serde_core", "1.0.229"),
        ("serde_derive", "1.0.229"),
        ("pin-project-lite", "0.2.18"),
    ] {
        let found = versions(name);
        assert!(!found.is_empty(), "{name} missing from Cargo.lock");
        if found.iter().any(|v| v == yanked) {
            bad.push(format!("{name} {yanked}"));
        }
    }
    assert!(bad.is_empty(), "yanked versions still locked: {bad:?}");
}

#[test]
fn deny_toml_documents_the_curve25519_ignore() {
    let d = read("deny.toml");
    let line = d
        .lines()
        .find(|l| l.trim_start().starts_with("\"RUSTSEC-2026-0620\""))
        .expect("deny.toml must ignore RUSTSEC-2026-0620");
    let comment = line.split_once('#').expect("the ignore needs a comment").1;
    for need in ["curve25519-dalek", "4.x", "nightly", "stable", "5.1.0"] {
        assert!(
            comment.contains(need),
            "comment missing {need:?}: {comment}"
        );
    }
    assert!(
        !d.contains("unmaintained crates with no"),
        "the comment above the list still says every entry is unmaintained"
    );
}

/// The lines of one job in ci.yml (two-space indented key under `jobs:`).
fn job(ci: &str, name: &str) -> String {
    let header = format!("  {name}:");
    let mut lines = ci.lines().skip_while(|l| *l != header);
    assert!(lines.next().is_some(), "no job {name}");
    lines
        .take_while(|l| l.is_empty() || l.starts_with("    ") || l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn ci_runs_only_supply_chain_weekly() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.lines().any(|l| l == "  schedule:"),
        "no schedule trigger"
    );
    let crons: Vec<&str> = ci
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("- cron:"))
        .collect();
    assert_eq!(crons.len(), 1, "expected one cron line: {crons:?}");
    let fields: Vec<&str> = crons[0]
        .trim()
        .trim_matches(['"', '\''])
        .split_whitespace()
        .collect();
    assert_eq!(fields.len(), 5, "{fields:?}");
    let minute: u8 = fields[0].parse().expect("a single minute");
    assert!(
        (1..60).contains(&minute),
        "minute must be off the full hour"
    );
    assert!(fields[1].parse::<u8>().expect("a single hour") < 24);
    assert_eq!((fields[2], fields[3]), ("*", "*"), "weekly: {fields:?}");
    assert!(
        fields[4].parse::<u8>().is_ok_and(|d| d <= 7),
        "weekday must be a single day: {fields:?}"
    );

    let skip = "if: github.event_name != 'schedule'";
    for name in ["check", "cross-build"] {
        assert!(
            job(&ci, name).lines().any(|l| l.trim() == skip),
            "{name} must be skipped on schedule events"
        );
    }
    let supply = job(&ci, "supply-chain");
    assert!(supply.contains("cargo deny check"));
    assert!(
        !supply.lines().any(|l| l.starts_with("    if:")),
        "supply-chain must run on schedule events"
    );
}

#[test]
fn lock_has_no_rc_dalek() {
    for (n, v) in lock_packages() {
        if n == "ed25519-dalek" || n == "curve25519-dalek" {
            assert!(!v.contains("-rc"), "{n} {v} is a release candidate");
        }
    }
}
