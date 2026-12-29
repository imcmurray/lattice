//! Black-box checks of the skipped-key cache through `seal` / `open`.

use lattice_core::CryptoSuite;
use lattice_identity::Keypair;
use lattice_session::SecureSession;

/// `MAX_SKIP` and `MAX_SKIPPED_KEYS` of the crate.
const SKIP: usize = 1000;
const CAP: usize = 2048;

fn pair() -> (SecureSession, SecureSession) {
    let a = Keypair::generate(CryptoSuite::Classical).unwrap();
    let b = Keypair::generate(CryptoSuite::Classical).unwrap();
    let (m1, pending) = SecureSession::initiate(&a, b.public(), b"").unwrap();
    let (m2, sb) = SecureSession::respond(&b, a.public(), b"", &m1).unwrap();
    (pending.finish(&m2).unwrap(), sb)
}

fn msg(i: usize) -> Vec<u8> {
    format!("m{i}").into_bytes()
}

fn tampered(frame: &[u8]) -> Vec<u8> {
    let mut f = frame.to_vec();
    *f.last_mut().unwrap() ^= 1;
    f
}

#[test]
fn many_consumed_skipped_keys_all_decrypt() {
    let (mut a, mut b) = pair();
    for i in 0..5000 {
        let first = a.seal(&msg(2 * i)).unwrap();
        let second = a.seal(&msg(2 * i + 1)).unwrap();
        assert_eq!(b.open(&second).unwrap(), msg(2 * i + 1), "round {i}");
        assert_eq!(b.open(&first).unwrap(), msg(2 * i), "round {i}");
    }
}

#[test]
fn eviction_drops_the_oldest_keys_still_present() {
    let (mut a, mut b) = pair();
    let last = 3 * SKIP + 2; // 3002
    let frames: Vec<Vec<u8>> = (0..=last).map(|i| a.seal(&msg(i)).unwrap()).collect();
    let open = |b: &mut SecureSession, i: usize| {
        assert_eq!(b.open(&frames[i]).unwrap(), msg(i), "message {i}");
    };

    // Each of these skips SKIP keys: 0..=999 and 1001..=2000.
    open(&mut b, SKIP);
    open(&mut b, 2 * SKIP + 1);
    // Consume some of the oldest.
    for i in 0..10 {
        open(&mut b, i);
    }
    // A rejected frame commits nothing, so key 10 is still there.
    assert!(b.open(&tampered(&frames[last])).is_err());
    open(&mut b, 10);
    // 1989 present + 1000 new: the 941 oldest present (11..=951) are evicted.
    open(&mut b, last);

    let first_kept = 3 * SKIP - CAP; // 952
    for i in [11, 500, first_kept - 1] {
        assert!(b.open(&frames[i]).is_err(), "message {i} was evicted");
    }
    // A failed open of a cached key keeps the key.
    assert!(b.open(&tampered(&frames[first_kept])).is_err());
    for i in (first_kept..SKIP)
        .chain(SKIP + 1..2 * SKIP + 1)
        .chain(2 * SKIP + 2..last)
    {
        open(&mut b, i);
    }
    // Consumed keys do not come back.
    for i in [0, first_kept, last - 1] {
        assert!(b.open(&frames[i]).is_err(), "message {i} replayed");
    }
}
