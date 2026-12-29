#![cfg(feature = "storage")]
//! Black-box storage tests for device keys / root forgetting / revocation
//! caches (spec criteria 9-15). Age backend only, unique temp dir per test.

use lattice_core::{CryptoSuite, PeerId, Verify};
use lattice_identity::storage::{IdentityStore, MAX_PEER_REVOCATIONS};
use lattice_identity::Keypair;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup() -> (IdentityStore, Tmp) {
    std::env::set_var("LATTICE_STORAGE", "age");
    std::env::set_var("LATTICE_PASSPHRASE", "correct horse battery staple");
    let dir = std::env::temp_dir().join(format!(
        "lattice-sd-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    (IdentityStore::with_dir(dir.clone()), Tmp(dir))
}

fn pid(n: u32) -> PeerId {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    PeerId(b)
}

const H: CryptoSuite = CryptoSuite::Hybrid;
const FAR: u64 = 4_000_000_000;

#[test]
fn device_roundtrip() {
    let (st, t) = setup();
    let root = st.load_or_create(H).unwrap();
    let d = st.provision_device(&root.keypair, H, FAR).unwrap();
    let l = st.load_device(H).unwrap().expect("device present");
    assert_eq!(l.keypair.public().peer_id(), d.keypair.public().peer_id());
    assert_eq!(l.cert.to_bytes(), d.cert.to_bytes());
    assert_eq!(l.root.peer_id(), root.keypair.public().peer_id());
    assert_ne!(
        l.keypair.public().peer_id(),
        root.keypair.public().peer_id()
    );
    for f in ["device.age", "device.cert", "root.pub", "identity.age"] {
        assert!(t.0.join(f).exists(), "{f}");
    }
}

#[test]
fn load_device_none_when_absent() {
    let (st, _t) = setup();
    assert!(st.load_device(H).unwrap().is_none());
    st.load_or_create(H).unwrap();
    assert!(st.load_device(H).unwrap().is_none());
}

#[test]
fn forget_root_flow_and_import() {
    let (st, t) = setup();
    let root = st.load_or_create(H).unwrap();
    let phrase = root.keypair.mnemonic().to_string();
    let rid = root.keypair.public().peer_id();
    let d = st.provision_device(&root.keypair, H, FAR).unwrap();
    assert!(st.has_root().unwrap());
    st.forget_root().unwrap();
    assert!(!st.has_root().unwrap());
    assert!(st.load_root(H).unwrap().is_none());
    assert!(!t.0.join("identity.age").exists());
    let l = st.load_device(H).unwrap().unwrap();
    assert_eq!(l.keypair.public().peer_id(), d.keypair.public().peer_id());
    assert!(st.load_or_create(H).is_err());
    assert!(!t.0.join("identity.age").exists());

    // different valid phrase / invalid phrase
    let other = Keypair::generate(H).unwrap();
    assert!(st.import_root(H, other.mnemonic()).is_err());
    assert!(st.import_root(H, "not a valid mnemonic phrase").is_err());
    assert!(!st.has_root().unwrap());

    let r = st.import_root(H, &phrase).unwrap();
    assert_eq!(r.keypair.public().peer_id(), rid);
    assert!(!r.created && !r.migrated);
    assert!(st.has_root().unwrap());
    assert_eq!(
        st.load_root(H).unwrap().unwrap().keypair.public().peer_id(),
        rid
    );
    // idempotent
    assert!(st.import_root(H, &phrase).is_ok());
}

#[test]
fn forget_root_without_device_errs_and_keeps_root() {
    let (st, _t) = setup();
    let root = st.load_or_create(H).unwrap();
    assert!(st.forget_root().is_err());
    assert!(st.has_root().unwrap());
    let l = st.load_root(H).unwrap().unwrap();
    assert_eq!(
        l.keypair.public().peer_id(),
        root.keypair.public().peer_id()
    );
}

#[test]
fn legacy_root_only_store_keeps_root() {
    let (st, _t) = setup();
    let root = st.load_or_create(H).unwrap();
    let rid = root.keypair.public().peer_id();
    assert!(st.load_device(H).unwrap().is_none());
    let again = st.load_root(H).unwrap().unwrap();
    assert_eq!(again.keypair.public().peer_id(), rid);
    st.provision_device(&again.keypair, H, FAR).unwrap();
    let d = st.load_device(H).unwrap().unwrap();
    assert_eq!(d.root.peer_id(), rid);
    assert_eq!(
        st.load_root(H).unwrap().unwrap().keypair.public().peer_id(),
        rid
    );
}

#[test]
fn load_device_rejects_mismatched_cert() {
    let (st, t) = setup();
    let root = st.load_or_create(H).unwrap();
    st.provision_device(&root.keypair, H, FAR).unwrap();

    // cert for another device, same root
    let other_dev = Keypair::generate(H).unwrap();
    let c = root
        .keypair
        .authorize_device(other_dev.public(), FAR)
        .unwrap();
    let orig = std::fs::read(t.0.join("device.cert")).unwrap();
    std::fs::write(t.0.join("device.cert"), c.to_bytes()).unwrap();
    assert!(st.load_device(H).is_err());

    // cert for this device but signed by another root
    std::fs::write(t.0.join("device.cert"), &orig).unwrap();
    assert!(st.load_device(H).unwrap().is_some());
    let imposter = Keypair::generate(H).unwrap();
    let c2 = imposter.authorize_device(other_dev.public(), FAR).unwrap();
    std::fs::write(t.0.join("device.cert"), c2.to_bytes()).unwrap();
    assert!(st.load_device(H).is_err());

    // garbage
    std::fs::write(t.0.join("device.cert"), b"garbage").unwrap();
    assert!(st.load_device(H).is_err());

    // tampered cert (flip last byte = signature)
    let mut tam = orig.clone();
    *tam.last_mut().unwrap() ^= 1;
    std::fs::write(t.0.join("device.cert"), &tam).unwrap();
    assert!(st.load_device(H).is_err());

    // missing cert while secret present
    std::fs::remove_file(t.0.join("device.cert")).unwrap();
    assert!(st.load_device(H).is_err());
}

#[test]
fn store_device_validates() {
    let (st, t) = setup();
    let root = Keypair::generate(H).unwrap();
    let dev = Keypair::generate(H).unwrap();
    let other = Keypair::generate(H).unwrap();
    let cert = root.authorize_device(other.public(), FAR).unwrap();
    // cert is for `other`, not `dev`
    assert!(st.store_device(&dev, &cert, root.public()).is_err());
    assert!(!t.0.join("device.age").exists());
    assert!(!t.0.join("device.cert").exists());
    // wrong root public
    let good = root.authorize_device(dev.public(), FAR).unwrap();
    assert!(st.store_device(&dev, &good, other.public()).is_err());
    assert!(!t.0.join("root.pub").exists());
    // ok
    st.store_device(&dev, &good, root.public()).unwrap();
    assert!(st.load_device(H).unwrap().is_some());
    assert_eq!(
        st.root_public().unwrap().unwrap().peer_id(),
        root.public().peer_id()
    );
}

#[test]
fn revocation_files() {
    let (st, t) = setup();
    let root = Keypair::generate(H).unwrap();
    assert!(st.load_revocation().unwrap().is_none());
    let l = root.revoke_devices(1, 1, &[pid(1)]).unwrap();
    st.store_revocation(&l).unwrap();
    assert_eq!(
        st.load_revocation().unwrap().unwrap().to_bytes(),
        l.to_bytes()
    );
    std::fs::write(t.0.join("revocation.bin"), b"junk").unwrap();
    assert!(st.load_revocation().is_err());
}

#[test]
fn peer_revocations() {
    let (st, t) = setup();
    assert!(st.load_peer_revocations().unwrap().is_empty());
    let root = Keypair::generate(H).unwrap();
    let l1 = root.revoke_devices(5, 1, &[pid(1)]).unwrap();
    let l1_eq = root.revoke_devices(5, 2, &[pid(2)]).unwrap();
    let l_lo = root.revoke_devices(4, 1, &[]).unwrap();
    let l_hi = root.revoke_devices(6, 1, &[pid(3)]).unwrap();
    assert!(st.store_peer_revocation(&l1).unwrap());
    assert!(!st.store_peer_revocation(&l1_eq).unwrap());
    assert!(!st.store_peer_revocation(&l_lo).unwrap());
    let got = st.load_peer_revocations().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].seq(), 5);
    assert!(got[0].is_revoked(&pid(1)));
    assert!(st.store_peer_revocation(&l_hi).unwrap());
    let got = st.load_peer_revocations().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].seq(), 6);

    // garbage and misnamed files are skipped
    std::fs::write(t.0.join("peers").join("garbage.rev"), b"xx").unwrap();
    let other = Keypair::generate(H).unwrap();
    let lo = other.revoke_devices(1, 1, &[]).unwrap();
    std::fs::write(
        t.0.join("peers").join(format!("{}.rev", "00".repeat(32))),
        lo.to_bytes(),
    )
    .unwrap();
    let got = st.load_peer_revocations().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].seq(), 6);
}

fn classical() -> Keypair {
    Keypair::generate(CryptoSuite::Classical).unwrap()
}

fn peer_file(t: &Tmp, k: &Keypair) -> PathBuf {
    t.0.join("peers")
        .join(format!("{}.rev", k.public().peer_id()))
}

fn set_mtime(p: &std::path::Path, secs: u64) {
    std::fs::File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
        .unwrap();
}

/// Write `n` lists straight to `peers/`; file `i` has modification time `1000 + i`.
fn seed(t: &Tmp, n: usize) -> Vec<Keypair> {
    std::fs::create_dir_all(t.0.join("peers")).unwrap();
    (0..n)
        .map(|i| {
            let k = classical();
            let l = k.revoke_devices(1, 1, &[]).unwrap();
            std::fs::write(peer_file(t, &k), l.to_bytes()).unwrap();
            set_mtime(&peer_file(t, &k), 1000 + i as u64);
            k
        })
        .collect()
}

fn store(st: &IdentityStore, k: &Keypair) -> lattice_core::Result<bool> {
    st.store_peer_revocation(&k.revoke_devices(1, 1, &[]).unwrap())
}

fn file_count(t: &Tmp) -> usize {
    std::fs::read_dir(t.0.join("peers")).unwrap().count()
}

#[test]
fn full_cache_evicts_badly_named_files_first_then_oldest() {
    let (st, t) = setup();
    let s = seed(&t, MAX_PEER_REVOCATIONS - 2);
    let junk = t.0.join("peers").join("junk.rev");
    let upper = t.0.join("peers").join(format!("{}.rev", "AB".repeat(32)));
    for p in [&junk, &upper] {
        std::fs::write(p, b"x").unwrap();
        set_mtime(p, 3_000_000_000);
    }
    let (a, b, c) = (classical(), classical(), classical());
    assert!(store(&st, &a).unwrap());
    assert!(store(&st, &b).unwrap());
    assert!(peer_file(&t, &s[0]).exists(), "badly named files go first");
    assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS);
    assert!(!junk.exists() && !upper.exists());
    assert!(store(&st, &c).unwrap());
    assert!(!peer_file(&t, &s[0]).exists());
    assert!(peer_file(&t, &s[1]).exists());
    assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS);
}

#[test]
fn eviction_skips_known_peers_and_the_stored_root() {
    let (st, t) = setup();
    // 256 others plus our own, which does not count.
    let s = seed(&t, MAX_PEER_REVOCATIONS + 1);
    std::fs::write(t.0.join("root.pub"), s[0].public().to_bytes()).unwrap();
    st.add_known_peer(&s[1].public().peer_id()).unwrap();
    let new = classical();
    assert!(store(&st, &new).unwrap());
    assert!(peer_file(&t, &s[0]).exists());
    assert!(peer_file(&t, &s[1]).exists());
    assert!(!peer_file(&t, &s[2]).exists());
    assert!(peer_file(&t, &s[3]).exists());
    assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS + 1);
}

#[test]
fn own_list_fits_beside_a_full_cache() {
    let (st, t) = setup();
    seed(&t, MAX_PEER_REVOCATIONS);
    let own = classical();
    std::fs::write(t.0.join("root.pub"), own.public().to_bytes()).unwrap();
    assert!(store(&st, &own).unwrap());
    assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS + 1);
    assert_eq!(
        st.load_peer_revocations().unwrap().len(),
        MAX_PEER_REVOCATIONS + 1
    );
}

#[test]
fn nothing_is_written_when_nothing_may_be_evicted() {
    for case in ["all known", "bad known_peers", "bad root.pub"] {
        let (st, t) = setup();
        let s = seed(&t, MAX_PEER_REVOCATIONS);
        match case {
            "all known" => {
                for k in &s {
                    st.add_known_peer(&k.public().peer_id()).unwrap();
                }
            }
            "bad known_peers" => std::fs::write(t.0.join("known_peers"), b"junk").unwrap(),
            _ => std::fs::write(t.0.join("root.pub"), b"junk").unwrap(),
        }
        let new = classical();
        assert!(store(&st, &new).is_err(), "{case}");
        assert!(!peer_file(&t, &new).exists(), "{case}");
        assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS, "{case}");
        // A newer list for a cached root is still stored.
        let newer = s[0].revoke_devices(2, 1, &[]).unwrap();
        assert!(st.store_peer_revocation(&newer).unwrap(), "{case}");

        // Badly named files may be chosen even then.
        std::fs::remove_file(peer_file(&t, &s[1])).unwrap();
        let junk = t.0.join("peers").join("junk.rev");
        std::fs::write(&junk, b"x").unwrap();
        assert!(store(&st, &new).unwrap(), "{case}");
        assert!(!junk.exists(), "{case}");
    }
}

#[test]
fn over_cap_directory_is_brought_down_to_the_cap() {
    let (st, t) = setup();
    let s = seed(&t, MAX_PEER_REVOCATIONS + 5);
    assert!(store(&st, &classical()).unwrap());
    assert_eq!(file_count(&t), MAX_PEER_REVOCATIONS);
    for k in &s[..6] {
        assert!(!peer_file(&t, k).exists());
    }
    assert!(peer_file(&t, &s[6]).exists());
}

#[test]
fn load_is_oldest_first_and_keeps_the_newest() {
    let (st, t) = setup();
    let s = seed(&t, MAX_PEER_REVOCATIONS + 3);
    let got: Vec<PeerId> = st
        .load_peer_revocations()
        .unwrap()
        .iter()
        .map(|l| l.root().clone())
        .collect();
    let want: Vec<PeerId> = s[2..].iter().map(|k| k.public().peer_id()).collect();
    assert_eq!(got, want);
}

#[test]
fn remove_peer_revocation_deletes_and_tolerates_absence() {
    let (st, t) = setup();
    let k = classical();
    let id = k.public().peer_id();
    st.remove_peer_revocation(&id).unwrap();
    store(&st, &k).unwrap();
    st.remove_peer_revocation(&id).unwrap();
    assert!(!peer_file(&t, &k).exists());
    st.remove_peer_revocation(&id).unwrap();
}

// --- config.toml, durable writes and the plaintext `identity` file ----------

const C: CryptoSuite = CryptoSuite::Classical;

/// Every file and directory under `dir`, with file contents.
fn snapshot(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.insert(p.clone(), None);
                todo.push(p);
            } else {
                out.insert(p.clone(), Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// An age store with a root and, if asked, a device. Returns the root phrase.
fn populated(with_device: bool) -> (IdentityStore, Tmp, String) {
    let (st, t) = setup();
    let root = st.load_or_create(C).unwrap();
    if with_device {
        st.provision_device(&root.keypair, C, FAR).unwrap();
    }
    let phrase = root.keypair.mnemonic().to_string();
    (st, t, phrase)
}

fn spaced(phrase: &str) -> String {
    format!(
        "  \n{}\t\n\n",
        phrase.split_whitespace().collect::<Vec<_>>().join("   ")
    )
}

fn assert_no_phrase(msg: &str, phrase: &str) {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    for w in words.windows(3) {
        assert!(!msg.contains(&w.join(" ")), "message leaks words: {msg}");
    }
}

fn err_of<T>(r: lattice_core::Result<T>, what: &str) -> String {
    match r {
        Ok(_) => panic!("{what}: expected an error"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn bad_config_fails_every_method_and_changes_nothing() {
    let cases: [(&str, Option<&[u8]>); 7] = [
        ("garbage", Some(b"\x00\x01 not toml [[[")),
        ("empty", Some(b"")),
        ("comment only", Some(b"# nothing here\n")),
        ("only unknown keys", Some(b"colour = \"red\"\n")),
        ("unknown backend", Some(b"backend = \"cloud\"\n")),
        ("invalid utf-8", Some(b"backend = \"age-file\"\n\xff\xfe\n")),
        ("directory", None),
    ];
    let (st, t, phrase) = populated(true);
    let root = Keypair::from_mnemonic(C, &phrase).unwrap();
    let dev = Keypair::generate(C).unwrap();
    let cert = root.authorize_device(dev.public(), FAR).unwrap();
    // A plaintext file too: a bad config must not get it deleted or migrated.
    std::fs::write(t.0.join("identity"), &phrase).unwrap();
    let config = t.0.join("config.toml");

    for (name, content) in cases {
        std::fs::remove_file(&config)
            .or_else(|_| std::fs::remove_dir(&config))
            .unwrap();
        match content {
            Some(c) => std::fs::write(&config, c).unwrap(),
            None => std::fs::create_dir(&config).unwrap(),
        }
        let before = snapshot(&t.0);
        let errors = [
            ("load_or_create", err_of(st.load_or_create(C), name)),
            ("load_root", err_of(st.load_root(C), name)),
            ("has_root", err_of(st.has_root(), name)),
            ("load_device", err_of(st.load_device(C), name)),
            ("import_root", err_of(st.import_root(C, &phrase), name)),
            (
                "store_device",
                err_of(st.store_device(&dev, &cert, root.public()), name),
            ),
            (
                "provision_device",
                err_of(st.provision_device(&root, C, FAR), name),
            ),
            ("forget_root", err_of(st.forget_root(), name)),
        ];
        for (method, msg) in errors {
            assert!(
                msg.contains(config.to_str().unwrap()),
                "{name}/{method}: {msg}"
            );
            assert!(msg.contains("backend"), "{name}/{method}: {msg}");
            assert_no_phrase(&msg, &phrase);
        }
        assert_eq!(snapshot(&t.0), before, "{name}");
    }
}

#[test]
fn unknown_extra_config_keys_are_ignored() {
    let (st, t, _) = populated(false);
    std::fs::write(
        t.0.join("config.toml"),
        "backend = \"age-file\"\nfuture = 1\n",
    )
    .unwrap();
    assert!(!st.load_or_create(C).unwrap().created);
}

#[test]
fn first_run_records_backend_privately_and_leaves_no_temp_files() {
    let (st, t) = setup();
    assert!(st.load_or_create(C).unwrap().created);
    let config = std::fs::read_to_string(t.0.join("config.toml")).unwrap();
    assert!(config.contains("age-file"), "{config}");
    for p in snapshot(&t.0).keys() {
        assert!(p.extension().is_none_or(|x| x != "tmp"), "{p:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["config.toml", "identity.age", "root.pub"] {
            let mode = std::fs::metadata(t.0.join(f)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
    }
}

#[test]
fn failed_secret_write_keeps_the_plaintext_file() {
    let (st, t) = setup();
    std::fs::create_dir_all(&t.0).unwrap();
    let k = classical();
    std::fs::write(t.0.join("identity"), k.mnemonic()).unwrap();
    // The temp file cannot be created, so the encrypted secret cannot be written.
    std::fs::create_dir(t.0.join("identity.age.tmp")).unwrap();
    assert!(st.load_or_create(C).is_err());
    assert_eq!(
        std::fs::read_to_string(t.0.join("identity")).unwrap(),
        k.mnemonic()
    );
    assert!(!t.0.join("identity.age").exists());
    assert!(!t.0.join("config.toml").exists());
}

#[test]
fn matching_plaintext_file_is_removed_by_each_load() {
    for with_device in [false, true] {
        let (st, t, phrase) = populated(with_device);
        let file = t.0.join("identity");
        let root_id = Keypair::from_mnemonic(C, &phrase).unwrap().peer_id_of();
        let dev_id = st
            .load_device(C)
            .unwrap()
            .map(|d| d.keypair.public().peer_id());
        assert_eq!(dev_id.is_some(), with_device);
        for content in [phrase.clone(), spaced(&phrase)] {
            std::fs::write(&file, &content).unwrap();
            let l = st.load_root(C).unwrap().unwrap();
            assert_eq!(l.keypair.public().peer_id(), root_id);
            assert!(!l.migrated && !l.created);
            assert!(!file.exists(), "load_root");

            std::fs::write(&file, &content).unwrap();
            let l = st.load_or_create(C).unwrap();
            assert_eq!(l.keypair.public().peer_id(), root_id);
            assert!(!l.migrated && !l.created);
            assert!(!file.exists(), "load_or_create");

            std::fs::write(&file, &content).unwrap();
            let d = st.load_device(C).unwrap();
            assert_eq!(d.map(|d| d.keypair.public().peer_id()), dev_id);
            assert!(!file.exists(), "load_device {with_device}");
        }
    }
}

trait PeerIdOf {
    fn peer_id_of(&self) -> PeerId;
}
impl PeerIdOf for Keypair {
    fn peer_id_of(&self) -> PeerId {
        self.public().peer_id()
    }
}

#[test]
fn differing_plaintext_file_fails_each_load_and_changes_nothing() {
    for with_device in [false, true] {
        let (st, t, phrase) = populated(with_device);
        let file = t.0.join("identity");
        let other = classical().mnemonic().to_string();
        let contents: [&[u8]; 4] = [
            other.as_bytes(),
            b"definitely not any recovery phrase at all",
            b"",
            b"\xff\xfe\x00",
        ];
        for content in contents {
            std::fs::write(&file, content).unwrap();
            let before = snapshot(&t.0);
            for msg in [
                err_of(st.load_root(C), "load_root"),
                err_of(st.load_or_create(C), "load_or_create"),
                err_of(st.load_device(C), "load_device"),
                err_of(st.import_root(C, &phrase), "import_root"),
            ] {
                assert!(msg.contains(file.to_str().unwrap()), "{msg}");
                assert_no_phrase(&msg, &phrase);
                assert_no_phrase(&msg, &other);
                assert_no_phrase(&msg, "definitely not any recovery phrase at all");
            }
            assert_eq!(snapshot(&t.0), before);
        }
        // A path that cannot be read as a file does not match either.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let before = snapshot(&t.0);
        assert!(st.load_root(C).is_err());
        assert!(st.load_device(C).is_err());
        assert_eq!(snapshot(&t.0), before);
    }
}

#[test]
fn plaintext_file_is_kept_when_the_stored_root_cannot_be_read() {
    let (st, t, phrase) = populated(true);
    std::fs::write(t.0.join("identity"), &phrase).unwrap();
    std::fs::write(t.0.join("identity.age"), b"damaged").unwrap();
    let before = snapshot(&t.0);
    assert!(st.load_root(C).is_err());
    assert!(st.load_or_create(C).is_err());
    assert!(st.load_device(C).is_err());
    assert_eq!(snapshot(&t.0), before);
    // Without the plaintext file, load_device does not read the root secret.
    std::fs::remove_file(t.0.join("identity")).unwrap();
    assert!(st.load_device(C).unwrap().is_some());
}

#[test]
fn plaintext_file_with_a_forgotten_root() {
    let (st, t, phrase) = populated(true);
    st.forget_root().unwrap();
    let file = t.0.join("identity");
    std::fs::write(&file, &phrase).unwrap();
    let before = snapshot(&t.0);
    for msg in [
        err_of(st.load_root(C), "load_root"),
        err_of(st.load_or_create(C), "load_or_create"),
        err_of(st.load_device(C), "load_device"),
    ] {
        assert!(msg.contains("import-root"), "{msg}");
        assert!(msg.contains(file.to_str().unwrap()), "{msg}");
        assert_no_phrase(&msg, &phrase);
    }
    assert_eq!(snapshot(&t.0), before);

    // A file that does not hold the imported phrase: nothing is written.
    std::fs::write(&file, classical().mnemonic()).unwrap();
    let before = snapshot(&t.0);
    let msg = err_of(st.import_root(C, &phrase), "import_root");
    assert!(msg.contains(file.to_str().unwrap()), "{msg}");
    assert_no_phrase(&msg, &phrase);
    assert_eq!(snapshot(&t.0), before);

    std::fs::write(&file, spaced(&phrase)).unwrap();
    st.import_root(C, &phrase).unwrap();
    assert!(!file.exists());
    assert!(st.load_root(C).unwrap().is_some());
    assert!(st.load_device(C).unwrap().is_some());
}

#[test]
fn recorded_backend_without_any_secret_rejects_a_plaintext_file() {
    let (st, t) = setup();
    std::fs::create_dir_all(&t.0).unwrap();
    std::fs::write(t.0.join("config.toml"), "backend = \"age-file\"\n").unwrap();
    std::fs::write(t.0.join("identity"), classical().mnemonic()).unwrap();
    let before = snapshot(&t.0);
    for msg in [
        err_of(st.load_root(C), "load_root"),
        err_of(st.load_or_create(C), "load_or_create"),
        err_of(st.load_device(C), "load_device"),
    ] {
        assert!(msg.contains("import-root"), "{msg}");
    }
    assert_eq!(snapshot(&t.0), before);
}

#[test]
fn plaintext_only_store_is_left_for_the_root_load_to_migrate() {
    let (st, t) = setup();
    std::fs::create_dir_all(&t.0).unwrap();
    let k = classical();
    let file = t.0.join("identity");
    std::fs::write(&file, k.mnemonic()).unwrap();
    assert!(st.load_device(C).unwrap().is_none());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), k.mnemonic());
    let l = st.load_or_create(C).unwrap();
    assert!(l.migrated && !l.created);
    assert_eq!(l.keypair.public().peer_id(), k.public().peer_id());
    assert!(!file.exists());
}

#[test]
fn forget_root_and_has_root_treat_the_plaintext_file_as_before() {
    let (st, t, phrase) = populated(true);
    std::fs::write(t.0.join("identity"), &phrase).unwrap();
    assert!(st.has_root().unwrap());
    st.forget_root().unwrap();
    assert!(!t.0.join("identity").exists());
    assert!(!st.has_root().unwrap());
}

#[test]
fn peer_revocation_cap() {
    let (st, _t) = setup();
    // Classical keys keep this fast.
    for _ in 0..MAX_PEER_REVOCATIONS {
        let r = Keypair::generate(CryptoSuite::Classical).unwrap();
        assert!(st
            .store_peer_revocation(&r.revoke_devices(1, 1, &[]).unwrap())
            .unwrap());
    }
    // A new root evicts an older stranger; the cache stays at the cap.
    let extra = Keypair::generate(CryptoSuite::Classical).unwrap();
    assert!(st
        .store_peer_revocation(&extra.revoke_devices(1, 1, &[]).unwrap())
        .unwrap());
    let got = st.load_peer_revocations().unwrap();
    assert_eq!(got.len(), MAX_PEER_REVOCATIONS);
    assert!(got.iter().any(|l| *l.root() == extra.public().peer_id()));
}
