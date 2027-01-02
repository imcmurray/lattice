//! Advisory floors: the locked D-Bus crates must not fall below the first
//! releases that fix their advisories. Only Cargo.lock is read, so this runs
//! offline and with or without the `iroh` feature.

use std::fs;
use std::path::PathBuf;

/// (advisory ID, crate, first fixed version)
const FLOORS: [(&str, &str, &str); 3] = [
    ("RUSTSEC-2026-0740", "zbus", "5.19.2"),
    ("RUSTSEC-2026-0741", "zvariant", "5.15.2"),
    ("RUSTSEC-2026-0752", "zbus", "5.19.3"),
];

fn read(name: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(name)).expect(name)
}

/// "5.19.3" -> (5, 19, 3). Panics on anything but three plain numbers.
fn parse_version(v: &str) -> (u64, u64, u64) {
    let number = |p: &str| -> u64 {
        Some(p)
            .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("not a plain numeric version: {v:?}"))
    };
    match v.split('.').collect::<Vec<_>>()[..] {
        [major, minor, patch] => (number(major), number(minor), number(patch)),
        _ => panic!("not a plain numeric version: {v:?}"),
    }
}

/// All locked versions of exactly this crate, from the text of Cargo.lock.
fn locked_versions(lock: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<&str> = None;
    for line in lock.lines() {
        if let Some(n) = line.strip_prefix("name = \"") {
            current = Some(n.trim_end_matches('"'));
        } else if let Some(v) = line.strip_prefix("version = \"") {
            if current.take() == Some(name) {
                out.push(v.trim_end_matches('"').to_string());
            }
        }
    }
    out
}

/// Err if `name` is missing, or if a locked version on the floor's major is
/// below the floor.
fn check_floor(lock: &str, id: &str, name: &str, floor: &str) -> Result<(), String> {
    let versions = locked_versions(lock, name);
    if versions.is_empty() {
        return Err(format!("{id}: crate {name} is missing from Cargo.lock"));
    }
    let min = parse_version(floor);
    for v in versions {
        let locked = parse_version(&v);
        if locked.0 == min.0 && locked < min {
            return Err(format!("{id}: {name} is locked at {v}, below {floor}"));
        }
    }
    Ok(())
}

/// Made-up lockfile text with one package per `(name, version)` pair.
fn fake_lock(packages: &[(&str, &str)]) -> String {
    packages
        .iter()
        .map(|(n, v)| format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n\n"))
        .collect()
}

#[test]
fn locked_crates_meet_advisory_floors() {
    let lock = read("Cargo.lock");
    let failures: Vec<String> = FLOORS
        .iter()
        .filter_map(|(id, name, floor)| check_floor(&lock, id, name, floor).err())
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn versions_compare_as_numbers() {
    assert!(parse_version("5.9.0") < parse_version("5.10.0"));
    assert!(parse_version("5.19.2") < parse_version("5.19.3"));
    assert!(parse_version("5.19.10") >= parse_version("5.19.3"));
    assert_eq!(parse_version("5.19.3"), parse_version("5.19.3"));
}

#[test]
#[should_panic(expected = "not a plain numeric version")]
fn pre_release_is_rejected() {
    parse_version("5.19.3-rc.1");
}

#[test]
fn missing_crate_fails() {
    let lock = fake_lock(&[("zbus_macros", "5.19.3")]);
    let err = check_floor(&lock, "ID", "zbus", "5.19.3").unwrap_err();
    assert!(err.contains("missing"), "{err}");
}

#[test]
fn any_version_below_floor_on_same_major_fails() {
    let lock = fake_lock(&[("zbus", "5.19.3"), ("zbus", "5.19.2")]);
    let err = check_floor(&lock, "ID", "zbus", "5.19.3").unwrap_err();
    assert_eq!(err, "ID: zbus is locked at 5.19.2, below 5.19.3");
}

#[test]
fn longer_names_are_not_matched() {
    let lock = fake_lock(&[
        ("zbus-secret-service-keyring-store", "1.0.0"),
        ("zbus_macros", "5.0.0"),
        ("zbus", "5.19.3"),
        ("zbus_names", "4.3.5"),
    ]);
    assert_eq!(locked_versions(&lock, "zbus"), ["5.19.3"]);
}

#[test]
fn every_floor_passes_at_and_fails_just_below() {
    for (id, name, floor) in FLOORS {
        let at = fake_lock(&[(name, floor)]);
        assert_eq!(check_floor(&at, id, name, floor), Ok(()));

        let (major, minor, patch) = parse_version(floor);
        let below = format!("{major}.{minor}.{}", patch - 1);
        let err = check_floor(&fake_lock(&[(name, &below)]), id, name, floor).unwrap_err();
        for part in [id, name, &below, floor] {
            assert!(err.contains(part), "{part} not in {err}");
        }

        let err = check_floor("", id, name, floor).unwrap_err();
        for part in [id, name, "missing"] {
            assert!(err.contains(part), "{part} not in {err}");
        }
    }
}

#[test]
fn anything_but_three_plain_numbers_panics() {
    for bad in [
        "", "5", "5.19", "5.19.3.1", "5..3", "5.19.x", "+5.19.3", "5.19.3+1", " 5.19.3",
    ] {
        let panic = std::panic::catch_unwind(|| parse_version(bad)).expect_err(bad);
        let message = panic.downcast_ref::<String>().expect(bad);
        assert!(message.contains(&format!("{bad:?}")), "{message}");
    }
}

#[test]
fn floor_and_other_majors_pass() {
    let lock = fake_lock(&[("zbus", "4.0.0"), ("zbus", "5.19.3")]);
    assert_eq!(check_floor(&lock, "ID", "zbus", "5.19.3"), Ok(()));
}
