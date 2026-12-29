//! At-rest identity storage (DESIGN.md ADR-005, ADR-013). Behind the `storage`
//! feature.
//!
//! Persists BIP39 mnemonics so a device keeps a stable identity across runs,
//! without leaving them in plaintext. A store holds two secret slots:
//!
//! - **root** — the recoverable root identity (keychain account
//!   `identity-mnemonic-<hex>` / `identity.age`). Needed only to issue/renew
//!   device certs and revocation lists; it can be removed from the store with
//!   [`IdentityStore::forget_root`] and restored from its phrase with
//!   [`IdentityStore::import_root`].
//! - **device** — the everyday Hybrid key (keychain account
//!   `device-mnemonic-<hex>` / `device.age`) plus its root-signed
//!   [`DeviceCert`] (`device.cert`) and the root's public identity
//!   (`root.pub`). The device mnemonic is never shown.
//!
//! Two backends, recorded in `<dir>/config.toml` and shared by both slots. Only
//! a missing `config.toml` means that no backend is recorded; one that cannot be
//! read, does not parse or names no known backend is an error, and nothing is
//! touched.
//!
//! - **Keyring (primary):** the OS keychain (macOS Keychain, Windows Credential
//!   Manager, Linux Secret Service), service `lattice`. Seamless, no passphrase.
//! - **age file (fallback):** an `age` scrypt/passphrase-encrypted file
//!   (`<dir>/identity.age`, `<dir>/device.age`, mode 0600), for headless hosts.
//!   The passphrase comes from `LATTICE_PASSPHRASE` or an interactive prompt.
//!
//! Other files: `device.cert`, `root.pub`, `revocation.bin` (this root's latest
//! [`RevocationList`]), `peers/<root peer id hex>.rev` (a bounded cache of
//! other roots' lists: at most [`MAX_PEER_REVOCATIONS`] besides our own root's;
//! a new root evicts badly named files first, then the least recently modified
//! list of a root that is not in `known_peers`), `known_peers` (root
//! PeerIds the user verified by comparing safety numbers: one lowercase hex id
//! per line, sorted, at most [`MAX_KNOWN_PEERS`]; a malformed file is an error,
//! never silently reset) and `seen_peers` (the last [`MAX_SEEN_PEERS`] roots
//! that authenticated, oldest first; a convenience cache that never marks
//! anyone verified, replaced if malformed).
//!
//! Files are written atomically and durably (temp file, sync, rename, then on
//! Unix a directory sync; mode 0600), so readers never see a torn file; two
//! simultaneous writers are last-writer-wins and may lose one update (no
//! locking).
//!
//! # Keychain accounts
//!
//! Entries are per store directory. An account is the slot name
//! (`identity-mnemonic` or `device-mnemonic`), `-`, and the hex of
//! `BLAKE3("lattice-keychain-account-v1" ‖ canonical directory path)`. After
//! the directory is moved or renamed its keychain secrets are no longer found:
//! restore the root with `lattice-net import-root`, and a new device key is
//! made.
//!
//! An entry under the slot name alone is also read when there is no per-store
//! entry. It is used only if it belongs to this store (its PeerId matches
//! `root.pub` or `device.cert`), and a load then moves it to the per-store
//! account. A keyring store with neither file uses such a root entry without
//! moving it. A save never overwrites a per-store entry holding a different
//! secret, except a device entry that matches the current `device.cert`.
//!
//! # Plaintext `identity` file
//!
//! With no root stored and no backend recorded, a plaintext `<dir>/identity`
//! file is migrated on first load: re-encrypted under the new scheme, then
//! deleted (no `.bak` copy). If a root is stored, a load deletes the file when
//! it holds the same mnemonic and fails otherwise. With a recorded backend and
//! no stored root, a load fails.
//!
//! Keyring errors other than "no entry" are fatal (fail closed): nothing is
//! generated or written. With a recorded keyring backend a failure to save a
//! secret is an error, never a silent fallback to a file. On hosts without a
//! working keychain set `LATTICE_STORAGE=age`.
//!
//! `load_or_create` never regenerates a forgotten root: if `root.pub` exists
//! but no root secret does, it fails and points at `import-root`.
//!
//! Env overrides: `LATTICE_DIR` (storage dir, default `~/.lattice`),
//! `LATTICE_PASSPHRASE` (age passphrase, skips the prompt),
//! `LATTICE_STORAGE=age` (force the age backend, skip the keychain entirely).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{DeviceCert, Keypair, PublicIdentity, RevocationList, MAX_REVOCATION_LIST_LEN};
use lattice_core::{CryptoSuite, Error, Identity, PeerId, Result, Verify};

const KEYRING_SERVICE: &str = "lattice";
const KEYRING_USER: &str = "identity-mnemonic";
const KEYRING_DEVICE_USER: &str = "device-mnemonic";
const KEYRING_ACCOUNT_DOMAIN: &[u8] = b"lattice-keychain-account-v1";

/// Max number of per-root peer revocation files under `<dir>/peers/`.
pub const MAX_PEER_REVOCATIONS: usize = 256;

/// Which backend an identity is stored under.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum StorageBackend {
    /// OS keychain (Secret Service / Keychain / Credential Manager).
    Keyring,
    /// `age` passphrase-encrypted file.
    AgeFile,
}

/// Result of [`IdentityStore::load_or_create`].
pub struct LoadedIdentity {
    /// The recovered or freshly-generated identity.
    pub keypair: Keypair,
    /// Where the mnemonic is stored.
    pub backend: StorageBackend,
    /// True if a new identity was generated this call.
    pub created: bool,
    /// True if migrated from a legacy plaintext file this call.
    pub migrated: bool,
}

/// Result of [`IdentityStore::load_device`].
pub struct LoadedDevice {
    /// The device keypair (Hybrid).
    pub keypair: Keypair,
    /// Root-signed certificate for the device key.
    pub cert: DeviceCert,
    /// The root's public identity (from `root.pub`; no secret touched).
    pub root: PublicIdentity,
    /// Where the device mnemonic is stored.
    pub backend: StorageBackend,
}

#[derive(Serialize, Deserialize, Default)]
struct Config {
    backend: Option<StorageBackend>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Root,
    Device,
}

impl Slot {
    /// The account name without a store suffix.
    fn old_account(self) -> &'static str {
        match self {
            Slot::Root => KEYRING_USER,
            Slot::Device => KEYRING_DEVICE_USER,
        }
    }
    fn age_name(self) -> &'static str {
        match self {
            Slot::Root => "identity.age",
            Slot::Device => "device.age",
        }
    }
}

/// Keychain operations, injectable so fail-closed behaviour is testable
/// without a keychain. All take the keyring account name.
struct Kr<'a> {
    /// Whether a store with no recorded backend, or an age store, may use the
    /// keychain.
    enabled: bool,
    load: &'a dyn Fn(&str) -> Result<Option<Zeroizing<String>>>,
    save: &'a dyn Fn(&str, &str) -> bool,
    delete: &'a dyn Fn(&str) -> Result<()>,
}

fn real_kr() -> Kr<'static> {
    Kr {
        enabled: keyring_enabled(),
        load: &keyring_load,
        save: &keyring_save,
        delete: &keyring_delete,
    }
}

/// A stored secret.
struct Found {
    phrase: Zeroizing<String>,
    /// It is in an entry without a store suffix that a load should move.
    movable: bool,
}

/// A per-directory identity store.
pub struct IdentityStore {
    dir: PathBuf,
}

impl IdentityStore {
    /// Open the default store (`$LATTICE_DIR` or `~/.lattice`).
    pub fn open_default() -> Self {
        let dir = std::env::var("LATTICE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
                PathBuf::from(home).join(".lattice")
            });
        Self { dir }
    }

    /// Open a store rooted at `dir`.
    pub fn with_dir(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("config.toml")
    }
    fn age_path(&self, slot: Slot) -> PathBuf {
        self.dir.join(slot.age_name())
    }
    fn legacy_path(&self) -> PathBuf {
        self.dir.join("identity")
    }
    fn cert_path(&self) -> PathBuf {
        self.dir.join("device.cert")
    }
    fn root_pub_path(&self) -> PathBuf {
        self.dir.join("root.pub")
    }
    fn revocation_path(&self) -> PathBuf {
        self.dir.join("revocation.bin")
    }
    fn peers_dir(&self) -> PathBuf {
        self.dir.join("peers")
    }

    // --- root ---------------------------------------------------------------

    /// Load the stored root identity, migrating a legacy plaintext file if
    /// present, or generate and persist a fresh one on first use.
    ///
    /// Never regenerates a forgotten root: if `root.pub` exists but no root
    /// secret is stored this fails (run `lattice-net import-root`).
    pub fn load_or_create(&self, suite: CryptoSuite) -> Result<LoadedIdentity> {
        self.load_or_create_with(suite, &real_kr())
    }

    fn load_or_create_with(&self, suite: CryptoSuite, kr: &Kr) -> Result<LoadedIdentity> {
        self.read_config()?;
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        if let Some(loaded) = self.load_existing_root(suite, kr)? {
            return Ok(loaded);
        }
        if self.root_pub_path().exists() {
            return Err(Error::Other(
                "the root identity is not in this store (it was forgotten); refusing to \
                 generate a new one — run `lattice-net import-root` to restore it"
                    .into(),
            ));
        }

        // First run: generate and persist.
        let keypair = Keypair::generate(suite)?;
        let phrase = Zeroizing::new(keypair.mnemonic().to_string());
        let backend = self.persist_slot(Slot::Root, &phrase, kr)?;
        self.ensure_root_pub(keypair.public())?;
        Ok(LoadedIdentity {
            keypair,
            backend,
            created: true,
            migrated: false,
        })
    }

    /// Load the root if one is stored (migrating a legacy plaintext file),
    /// else `Ok(None)`. Never generates.
    pub fn load_root(&self, suite: CryptoSuite) -> Result<Option<LoadedIdentity>> {
        self.load_root_with(suite, &real_kr())
    }

    fn load_root_with(&self, suite: CryptoSuite, kr: &Kr) -> Result<Option<LoadedIdentity>> {
        self.load_existing_root(suite, kr)
    }

    fn load_existing_root(&self, suite: CryptoSuite, kr: &Kr) -> Result<Option<LoadedIdentity>> {
        let cfg = self.read_config()?;
        let legacy = self.legacy_path();
        let has_plaintext = legacy.exists();

        // Load an existing identity.
        if let Some(found) = self.find_slot(Slot::Root, &cfg, kr)? {
            let keypair = Keypair::from_mnemonic(suite, &found.phrase)?;
            self.check_root_pub(keypair.public())?;
            if has_plaintext {
                self.check_plaintext(&found.phrase)?;
                self.remove_plaintext()?;
            }
            self.ensure_root_pub(keypair.public())?;
            let backend = self.backend_of(Slot::Root, &cfg);
            self.move_entry(Slot::Root, &found, kr);
            return Ok(Some(LoadedIdentity {
                keypair,
                backend,
                created: false,
                migrated: false,
            }));
        }

        if !has_plaintext {
            return Ok(None);
        }
        if cfg.backend.is_some() {
            return Err(self.plaintext_without_root());
        }

        // Migrate the plaintext mnemonic.
        let raw = Zeroizing::new(
            std::fs::read_to_string(&legacy).map_err(|e| io("read legacy identity", e))?,
        );
        let phrase = raw.trim();
        let keypair = Keypair::from_mnemonic(suite, phrase)?;
        self.check_root_pub(keypair.public())?;
        let backend = self.persist_slot(Slot::Root, phrase, kr)?;
        self.remove_plaintext()?;
        self.ensure_root_pub(keypair.public())?;
        Ok(Some(LoadedIdentity {
            keypair,
            backend,
            created: false,
            migrated: true,
        }))
    }

    /// Whether a root secret is stored. Age backend: whether `identity.age`
    /// exists (no passphrase). Keyring: reads the entry (non-NoEntry errors
    /// are fatal). No recorded backend: legacy file or probe.
    pub fn has_root(&self) -> Result<bool> {
        self.has_root_with(&real_kr())
    }

    fn has_root_with(&self, kr: &Kr) -> Result<bool> {
        let cfg = self.read_config()?;
        if cfg.backend.is_none() && self.legacy_path().exists() {
            return Ok(true);
        }
        self.slot_present(Slot::Root, &cfg, kr)
    }

    /// The root's public identity from `root.pub`, if the file exists.
    pub fn root_public(&self) -> Result<Option<PublicIdentity>> {
        match std::fs::read(self.root_pub_path()) {
            Ok(b) => Ok(Some(PublicIdentity::from_bytes(&b)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read root.pub", e)),
        }
    }

    /// Delete the root secret (and any legacy plaintext file) from this store.
    /// Requires a stored device (secret, `device.cert`, `root.pub`). Leaves the
    /// device, cert, `root.pub`, revocation files and `config.toml` intact.
    /// Back up the recovery phrase first: this is irreversible.
    ///
    /// Keychain deletes cover this store's root entry, and a root entry without
    /// a store suffix only if it belongs to this store.
    ///
    /// For an age-file store with the keyring enabled, a leftover keyring root
    /// entry (from an earlier keyring run) is deleted too. If that delete fails,
    /// the files are still removed and an error naming the stale entry is returned.
    pub fn forget_root(&self) -> Result<()> {
        self.forget_root_with(&real_kr())
    }

    fn forget_root_with(&self, kr: &Kr) -> Result<()> {
        let cfg = self.read_config()?;
        let device_ok = self.slot_present(Slot::Device, &cfg, kr)?
            && self.cert_path().exists()
            && self.root_pub_path().exists();
        if !device_ok {
            return Err(Error::Other(
                "refusing to forget the root: no complete device (key, certificate and \
                 root.pub) is stored here"
                    .into(),
            ));
        }
        if cfg.backend == Some(StorageBackend::Keyring) || (cfg.backend.is_none() && kr.enabled) {
            self.delete_root_entries(kr).map_err(|(_, e)| e)?;
        }
        // An age-file store may still have a root entry in the keyring; delete it
        // too, but never let a keyring failure leave identity.age in place.
        let stale_keyring = if cfg.backend == Some(StorageBackend::AgeFile) && kr.enabled {
            self.delete_root_entries(kr)
        } else {
            Ok(())
        };
        remove_if_exists(&self.age_path(Slot::Root))?;
        remove_if_exists(&self.legacy_path())?;
        if let Err((account, e)) = stale_keyring {
            return Err(Error::Other(format!(
                "the root file was removed, but the keyring entry `{account}` could not be \
                 deleted: {e}; remove it manually with your OS keychain tool"
            )));
        }
        Ok(())
    }

    /// Delete this store's root entry, then the one without a store suffix if it
    /// belongs here. An error carries the account it concerns.
    fn delete_root_entries(&self, kr: &Kr) -> std::result::Result<(), (String, Error)> {
        let old = Slot::Root.old_account();
        let account = self.account(Slot::Root).map_err(|e| (old.to_string(), e))?;
        (kr.delete)(&account).map_err(|e| (account, e))?;
        let old_err = |e| (old.to_string(), e);
        if let Some(phrase) = (kr.load)(old).map_err(old_err)? {
            if self.belongs(Slot::Root, &phrase).map_err(old_err)? {
                (kr.delete)(old).map_err(old_err)?;
            }
        }
        Ok(())
    }

    /// Restore the root from its recovery phrase. Errors on an invalid phrase,
    /// or if this store belongs to / holds a different root. Importing the same
    /// root twice is fine. A plaintext `identity` file must hold the same
    /// mnemonic (it is then deleted), else nothing is written.
    pub fn import_root(&self, suite: CryptoSuite, phrase: &str) -> Result<LoadedIdentity> {
        self.import_root_with(suite, phrase, &real_kr())
    }

    fn import_root_with(
        &self,
        suite: CryptoSuite,
        phrase: &str,
        kr: &Kr,
    ) -> Result<LoadedIdentity> {
        let cfg = self.read_config()?;
        let keypair = Keypair::from_mnemonic(suite, phrase)?;
        let pid = keypair.peer_id();
        if let Some(existing) = self.root_public()? {
            if existing.peer_id() != pid {
                return Err(Error::Other(format!(
                    "this store belongs to root {}",
                    existing.peer_id().fingerprint()
                )));
            }
        }
        let has_plaintext = self.legacy_path().exists();
        if has_plaintext {
            self.check_plaintext(keypair.mnemonic())?;
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        let backend = if let Some(found) = self.find_slot(Slot::Root, &cfg, kr)? {
            if Keypair::from_mnemonic(suite, &found.phrase)?.peer_id() != pid {
                return Err(Error::Other(
                    "a different root identity is already stored here".into(),
                ));
            }
            self.move_entry(Slot::Root, &found, kr);
            self.backend_of(Slot::Root, &cfg)
        } else {
            self.persist_slot(Slot::Root, keypair.mnemonic(), kr)?
        };
        self.ensure_root_pub(keypair.public())?;
        if has_plaintext {
            self.remove_plaintext()?;
        }
        Ok(LoadedIdentity {
            keypair,
            backend,
            created: false,
            migrated: false,
        })
    }

    // --- device -------------------------------------------------------------

    /// Load the device key, cert and root public identity. `Ok(None)` if no
    /// device secret is stored; `Err` if one is but the cert / `root.pub` are
    /// missing, unparsable or inconsistent. Expiry is not checked (the caller
    /// decides).
    ///
    /// The root secret is read only if a plaintext `identity` file exists: the
    /// file is deleted if it holds the stored root's mnemonic, and this fails
    /// if it does not or no root is stored. With no recorded backend and no
    /// device secret the file is left for the root load to migrate.
    pub fn load_device(&self, suite: CryptoSuite) -> Result<Option<LoadedDevice>> {
        self.load_device_with(suite, &real_kr())
    }

    fn load_device_with(&self, suite: CryptoSuite, kr: &Kr) -> Result<Option<LoadedDevice>> {
        let cfg = self.read_config()?;
        let found = self.find_slot(Slot::Device, &cfg, kr)?;
        if self.legacy_path().exists() && (cfg.backend.is_some() || found.is_some()) {
            self.settle_plaintext(suite, &cfg, kr)?;
        }
        let Some(found) = found else {
            return Ok(None);
        };
        let keypair = Keypair::from_mnemonic(suite, &found.phrase)?;
        let cert_bytes = std::fs::read(self.cert_path()).map_err(|e| io("read device.cert", e))?;
        let cert = DeviceCert::from_bytes(&cert_bytes)?;
        let root = self
            .root_public()?
            .ok_or_else(|| Error::Other("device key present but root.pub is missing".into()))?;
        check_device_consistency(&keypair, &cert, &root)?;
        let backend = self.backend_of(Slot::Device, &cfg);
        self.move_entry(Slot::Device, &found, kr);
        Ok(Some(LoadedDevice {
            keypair,
            cert,
            root,
            backend,
        }))
    }

    /// Persist a device key with its cert and the root's public identity.
    /// Validates consistency first (nothing is written on error). Replacing the
    /// device key with a different one is allowed. With the keychain, this
    /// store's device entry is replaced only if it matches the current
    /// `device.cert`; any other different secret there is an error.
    pub fn store_device(
        &self,
        device: &Keypair,
        cert: &DeviceCert,
        root: &PublicIdentity,
    ) -> Result<StorageBackend> {
        self.store_device_with(device, cert, root, &real_kr())
    }

    fn store_device_with(
        &self,
        device: &Keypair,
        cert: &DeviceCert,
        root: &PublicIdentity,
        kr: &Kr,
    ) -> Result<StorageBackend> {
        let cfg = self.read_config()?;
        check_device_consistency(device, cert, root)?;
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        let same = match self.find_slot(Slot::Device, &cfg, kr)? {
            Some(found) => {
                self.move_entry(Slot::Device, &found, kr);
                *found.phrase == device.mnemonic()
            }
            None => false,
        };
        let backend = if same {
            self.backend_of(Slot::Device, &cfg)
        } else {
            self.persist_slot(Slot::Device, device.mnemonic(), kr)?
        };
        write_atomic(&self.cert_path(), &cert.to_bytes())?;
        write_atomic(&self.root_pub_path(), &root.to_bytes())?;
        Ok(backend)
    }

    /// Generate a fresh device key under `suite`, have `root` certify it until
    /// `not_after` (Unix seconds), and persist everything.
    pub fn provision_device(
        &self,
        root: &Keypair,
        suite: CryptoSuite,
        not_after: u64,
    ) -> Result<LoadedDevice> {
        self.provision_device_with(root, suite, not_after, &real_kr())
    }

    fn provision_device_with(
        &self,
        root: &Keypair,
        suite: CryptoSuite,
        not_after: u64,
        kr: &Kr,
    ) -> Result<LoadedDevice> {
        let device = Keypair::generate(suite)?;
        let cert = root.authorize_device(device.public(), not_after)?;
        let backend = self.store_device_with(&device, &cert, root.public(), kr)?;
        Ok(LoadedDevice {
            keypair: device,
            cert,
            root: root.public().clone(),
            backend,
        })
    }

    // --- revocation ---------------------------------------------------------

    /// This root's latest list (`revocation.bin`). `None` if absent, `Err` if
    /// it does not parse.
    pub fn load_revocation(&self) -> Result<Option<RevocationList>> {
        read_revocation(&self.revocation_path())
    }

    /// Persist this root's list to `revocation.bin`.
    pub fn store_revocation(&self, list: &RevocationList) -> Result<()> {
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        write_atomic(&self.revocation_path(), &list.to_bytes())
    }

    /// Every `peers/*.rev` file with its modification time, oldest first (ties
    /// by name). A missing directory is empty.
    fn peer_files(&self) -> Result<Vec<(std::time::SystemTime, PathBuf)>> {
        let rd = match std::fs::read_dir(self.peers_dir()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io("read peers dir", e)),
        };
        let mut files: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "rev") && !p.is_dir())
            .map(|p| {
                let modified = std::fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                (modified, p)
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Cached lists of other roots (`peers/*.rev`), oldest modification first:
    /// the newest [`MAX_PEER_REVOCATIONS`] + 1 (room for our own root's list
    /// besides the others). Skips unparsable, oversized or misnamed files. The
    /// local store is trusted: lists were verified before being stored.
    pub fn load_peer_revocations(&self) -> Result<Vec<RevocationList>> {
        let mut out = Vec::new();
        for (_, p) in self.peer_files()?.into_iter().rev() {
            if out.len() > MAX_PEER_REVOCATIONS {
                break;
            }
            let Ok(Some(list)) = read_revocation(&p) else {
                continue;
            };
            let want = format!("{}.rev", list.root());
            if p.file_name().and_then(|n| n.to_str()) != Some(want.as_str()) {
                continue;
            }
            out.push(list);
        }
        out.reverse();
        Ok(out)
    }

    /// Cache a (caller-verified) list for another root. Overwrites only if the
    /// new list supersedes the stored one.
    ///
    /// The cap is [`MAX_PEER_REVOCATIONS`] roots, not counting the root in
    /// `root.pub`, whose list always fits. To make room for a new root, files
    /// with a bad name go first, then the least recently modified. Roots in
    /// `known_peers` and the `root.pub` root are never evicted; if either file
    /// cannot be read, only badly named files are. No secret is read.
    ///
    /// `Ok(true)` = written; `Ok(false)` = the stored list is the same or
    /// newer; `Err` = I/O failure, or no room and nothing may be evicted.
    pub fn store_peer_revocation(&self, list: &RevocationList) -> Result<bool> {
        let dir = self.peers_dir();
        std::fs::create_dir_all(&dir).map_err(|e| io("create peers dir", e))?;
        let path = dir.join(format!("{}.rev", list.root()));
        let mut victims = Vec::new();
        if path.exists() {
            if let Ok(Some(old)) = read_revocation(&path) {
                if !list.supersedes(&old) {
                    return Ok(false);
                }
            }
        } else {
            victims = self.peer_victims(list.root())?;
        }
        write_atomic(&path, &list.to_bytes())?;
        for v in victims {
            remove_if_exists(&v)?;
        }
        Ok(true)
    }

    /// The files to delete so that a new list for `root` fits under the cap.
    fn peer_victims(&self, root: &PeerId) -> Result<Vec<PathBuf>> {
        let own = self.root_public().map(|r| r.map(|r| r.peer_id()));
        let known = self.load_known_peers();
        let own_id = own.as_ref().ok().and_then(Option::as_ref);
        if own_id == Some(root) {
            return Ok(Vec::new());
        }
        let own_name = own_id.map(|r| format!("{r}.rev"));
        let files: Vec<PathBuf> = self
            .peer_files()?
            .into_iter()
            .map(|(_, p)| p)
            .filter(|p| p.file_name().and_then(|n| n.to_str()) != own_name.as_deref())
            .collect();
        if files.len() < MAX_PEER_REVOCATIONS {
            return Ok(Vec::new());
        }
        let need = files.len() + 1 - MAX_PEER_REVOCATIONS;

        let (mut victims, named): (Vec<PathBuf>, Vec<PathBuf>) =
            files.into_iter().partition(|p| !well_named_rev(p));
        if let (Ok(_), Ok(known)) = (&own, &known) {
            let protected: std::collections::HashSet<String> =
                known.iter().map(|r| format!("{r}.rev")).collect();
            victims.extend(named.into_iter().filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !protected.contains(n))
            }));
        }
        if victims.len() < need {
            return Err(Error::Other(format!(
                "no room for another revocation list: {MAX_PEER_REVOCATIONS} are cached and \
                 not enough of them may be evicted"
            )));
        }
        victims.truncate(need);
        Ok(victims)
    }

    /// Delete `peers/<root>.rev`; a missing file is Ok.
    pub fn remove_peer_revocation(&self, root: &PeerId) -> Result<()> {
        remove_if_exists(&self.peers_dir().join(format!("{root}.rev")))
    }

    // --- internals ----------------------------------------------------------

    /// Error if `root.pub` exists and names a different root.
    fn check_root_pub(&self, root: &PublicIdentity) -> Result<()> {
        if let Some(existing) = self.root_public()? {
            if existing.peer_id() != root.peer_id() {
                return Err(Error::Other(format!(
                    "the stored root differs from root.pub (this store belongs to root {})",
                    existing.peer_id().fingerprint()
                )));
            }
        }
        Ok(())
    }

    fn ensure_root_pub(&self, root: &PublicIdentity) -> Result<()> {
        if !self.root_pub_path().exists() {
            write_atomic(&self.root_pub_path(), &root.to_bytes())?;
        }
        Ok(())
    }

    fn backend_of(&self, slot: Slot, cfg: &Config) -> StorageBackend {
        cfg.backend.unwrap_or(if self.age_path(slot).exists() {
            StorageBackend::AgeFile
        } else {
            StorageBackend::Keyring
        })
    }

    fn dir_or_current(&self) -> &Path {
        if self.dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &self.dir
        }
    }

    /// This store's keychain account for `slot`. The directory must exist.
    fn account(&self, slot: Slot) -> Result<String> {
        let dir = self.dir_or_current();
        let path =
            std::fs::canonicalize(dir).map_err(|e| io(&format!("resolve {}", dir.display()), e))?;
        let mut h = blake3::Hasher::new();
        h.update(KEYRING_ACCOUNT_DOMAIN);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            h.update(path.as_os_str().as_bytes());
        }
        #[cfg(not(unix))]
        h.update(path.to_string_lossy().as_bytes());
        Ok(format!("{}-{}", slot.old_account(), h.finalize().to_hex()))
    }

    /// The keychain secret for `slot`: this store's entry, else the one without
    /// a store suffix if it is this store's. Changes nothing.
    fn keychain_find(&self, slot: Slot, cfg: &Config, kr: &Kr) -> Result<Option<Found>> {
        if matches!(
            std::fs::metadata(self.dir_or_current()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(None);
        }
        if let Some(phrase) = (kr.load)(&self.account(slot)?)? {
            return Ok(Some(Found {
                phrase,
                movable: false,
            }));
        }
        if !self.root_pub_path().exists() && !self.cert_path().exists() {
            // Nothing to compare with: only a keyring store's root is used, and
            // it stays where it is.
            if slot != Slot::Root || cfg.backend != Some(StorageBackend::Keyring) {
                return Ok(None);
            }
            return Ok((kr.load)(slot.old_account())?.map(|phrase| Found {
                phrase,
                movable: false,
            }));
        }
        match (kr.load)(slot.old_account())? {
            Some(phrase) if self.belongs(slot, &phrase)? => Ok(Some(Found {
                phrase,
                movable: true,
            })),
            _ => Ok(None),
        }
    }

    /// Whether `phrase` is this store's secret for `slot`, judged by `root.pub`
    /// and `device.cert`.
    fn belongs(&self, slot: Slot, phrase: &str) -> Result<bool> {
        let id_under = |suite| {
            Keypair::from_mnemonic(suite, phrase)
                .ok()
                .map(|k| k.peer_id())
        };
        Ok(match slot {
            Slot::Root => {
                if let Some(root) = self.root_public()? {
                    id_under(root.suite()) == Some(root.peer_id())
                } else if let Some(cert) = self.device_cert()? {
                    [CryptoSuite::Classical, CryptoSuite::Hybrid]
                        .into_iter()
                        .any(|s| id_under(s).as_ref() == Some(cert.root()))
                } else {
                    false
                }
            }
            Slot::Device => match self.device_cert()? {
                Some(cert) => id_under(cert.device().suite()) == Some(cert.device().peer_id()),
                None => false,
            },
        })
    }

    fn device_cert(&self) -> Result<Option<DeviceCert>> {
        match std::fs::read(self.cert_path()) {
            Ok(b) => Ok(Some(DeviceCert::from_bytes(&b)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read device.cert", e)),
        }
    }

    /// Move a secret to this store's account. The old entry is deleted only
    /// once the new one reads back identical; a failure leaves it in place.
    fn move_entry(&self, slot: Slot, found: &Found, kr: &Kr) {
        if !found.movable {
            return;
        }
        let Ok(account) = self.account(slot) else {
            return;
        };
        if !(kr.save)(&account, &found.phrase) {
            return;
        }
        match (kr.load)(&account) {
            Ok(Some(back)) if *back == *found.phrase => {
                let _ = (kr.delete)(slot.old_account());
            }
            // A differing copy would be read ahead of the old entry.
            Ok(Some(_)) => {
                let _ = (kr.delete)(&account);
            }
            _ => {}
        }
    }

    /// Save to this store's account without overwriting a different secret,
    /// other than a device one that matches `device.cert`. `Ok(false)` means
    /// the keychain did not accept the save.
    fn keychain_save(&self, slot: Slot, mnemonic: &str, kr: &Kr) -> Result<bool> {
        let account = self.account(slot)?;
        if let Some(existing) = (kr.load)(&account)? {
            if same_mnemonic(&existing, mnemonic) {
                return Ok(true);
            }
            if slot != Slot::Device || !self.belongs(slot, &existing)? {
                return Err(Error::Other(format!(
                    "the keychain entry `{account}` holds a different secret; remove that entry \
                     or use another LATTICE_DIR"
                )));
            }
        }
        Ok((kr.save)(&account, mnemonic))
    }

    fn find_slot(&self, slot: Slot, cfg: &Config, kr: &Kr) -> Result<Option<Found>> {
        match cfg.backend {
            Some(StorageBackend::Keyring) => return self.keychain_find(slot, cfg, kr),
            Some(StorageBackend::AgeFile) => {}
            // No recorded backend: probe keychain, then an age file.
            None => {
                if kr.enabled {
                    if let Some(found) = self.keychain_find(slot, cfg, kr)? {
                        return Ok(Some(found));
                    }
                }
            }
        }
        if !self.age_path(slot).exists() {
            return Ok(None);
        }
        Ok(Some(Found {
            phrase: self.age_load(slot)?,
            movable: false,
        }))
    }

    /// Like `find_slot` but never decrypts (no passphrase).
    fn slot_present(&self, slot: Slot, cfg: &Config, kr: &Kr) -> Result<bool> {
        match cfg.backend {
            Some(StorageBackend::Keyring) => Ok(self.keychain_find(slot, cfg, kr)?.is_some()),
            Some(StorageBackend::AgeFile) => Ok(self.age_path(slot).exists()),
            None => {
                if kr.enabled && self.keychain_find(slot, cfg, kr)?.is_some() {
                    return Ok(true);
                }
                Ok(self.age_path(slot).exists())
            }
        }
    }

    /// Error unless the plaintext `identity` file holds the mnemonic `phrase`.
    fn check_plaintext(&self, phrase: &str) -> Result<()> {
        let path = self.legacy_path();
        let matches = std::fs::read_to_string(&path)
            .map(Zeroizing::new)
            .is_ok_and(|s| same_mnemonic(&s, phrase));
        if matches {
            return Ok(());
        }
        Err(Error::Other(format!(
            "{} does not match the root identity; if you still need it keep a copy somewhere \
             safe, then move the file out of the store directory or delete it, and run again",
            path.display()
        )))
    }

    fn plaintext_without_root(&self) -> Error {
        Error::Other(format!(
            "{} exists but no root identity is stored; run `lattice-net import-root` with that \
             phrase (which removes the file), or move the file away",
            self.legacy_path().display()
        ))
    }

    fn remove_plaintext(&self) -> Result<()> {
        let path = self.legacy_path();
        std::fs::remove_file(&path).map_err(|e| {
            Error::Other(format!(
                "remove legacy plaintext identity {}: {e}",
                path.display()
            ))
        })
    }

    /// Delete the plaintext file once it is shown to hold the stored root.
    fn settle_plaintext(&self, suite: CryptoSuite, cfg: &Config, kr: &Kr) -> Result<()> {
        let Some(found) = self.find_slot(Slot::Root, cfg, kr)? else {
            return Err(self.plaintext_without_root());
        };
        let suite = self.root_public()?.map_or(suite, |r| r.suite());
        let keypair = Keypair::from_mnemonic(suite, &found.phrase)?;
        self.check_root_pub(keypair.public())?;
        self.check_plaintext(&found.phrase)?;
        self.remove_plaintext()?;
        self.move_entry(Slot::Root, &found, kr);
        Ok(())
    }

    /// Store a slot's mnemonic under the recorded backend (failing closed), or
    /// choose one (keychain if available, else age file) and record it.
    fn persist_slot(&self, slot: Slot, mnemonic: &str, kr: &Kr) -> Result<StorageBackend> {
        match self.read_config()?.backend {
            Some(StorageBackend::Keyring) => {
                if self.keychain_save(slot, mnemonic, kr)? {
                    Ok(StorageBackend::Keyring)
                } else {
                    Err(Error::Other(
                        "could not save the secret to the OS keychain (the recorded backend); \
                         not falling back to a file"
                            .into(),
                    ))
                }
            }
            Some(StorageBackend::AgeFile) => {
                self.age_save(slot, mnemonic)?;
                Ok(StorageBackend::AgeFile)
            }
            None => {
                if kr.enabled && self.keychain_save(slot, mnemonic, kr)? {
                    self.write_config(StorageBackend::Keyring)?;
                    Ok(StorageBackend::Keyring)
                } else {
                    self.age_save(slot, mnemonic)?;
                    self.write_config(StorageBackend::AgeFile)?;
                    Ok(StorageBackend::AgeFile)
                }
            }
        }
    }

    fn age_save(&self, slot: Slot, mnemonic: &str) -> Result<()> {
        let pass = passphrase(true)?;
        let ct = age_encrypt(&pass, mnemonic)?;
        write_atomic(&self.age_path(slot), &ct)
    }

    fn age_load(&self, slot: Slot) -> Result<Zeroizing<String>> {
        let ct = std::fs::read(self.age_path(slot))
            .map_err(|e| io(&format!("read {}", slot.age_name()), e))?;
        let pass = passphrase(false)?;
        age_decrypt(&pass, &ct)
    }

    /// Only a missing file means "no backend recorded".
    fn read_config(&self) -> Result<Config> {
        let path = self.config_path();
        let bad = |why: String| {
            Error::Other(format!(
                "{}: {why}; restore the file, or if it is damaged fix the \
                 `backend = \"keyring\"` / `backend = \"age-file\"` line",
                path.display()
            ))
        };
        let s = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(bad(format!("cannot read: {e}"))),
        };
        let cfg: Config = toml::from_str(&s).map_err(|e| bad(format!("invalid: {e}")))?;
        if cfg.backend.is_none() {
            return Err(bad("no `backend` value".into()));
        }
        Ok(cfg)
    }

    fn write_config(&self, backend: StorageBackend) -> Result<()> {
        let cfg = Config {
            backend: Some(backend),
        };
        let s = toml::to_string(&cfg).map_err(|e| Error::Other(format!("config encode: {e}")))?;
        write_atomic(&self.config_path(), s.as_bytes())
    }
}

// --- peer lists (known_peers / seen_peers) ----------------------------------

/// Max root PeerIds in `<dir>/known_peers`.
pub const MAX_KNOWN_PEERS: usize = 1024;
/// Max root PeerIds in `<dir>/seen_peers` (most recent kept).
pub const MAX_SEEN_PEERS: usize = 64;

/// Bytes per peer-list line: 64 hex chars plus `\n`.
const PEER_LINE_LEN: usize = 65;

/// Strict parser for a peer-list file: zero or more lines, each exactly 64
/// lowercase hex chars followed by '\n'. No blank lines, no '\r', no other
/// whitespace, no duplicates, at most `max` entries; file order is preserved.
pub fn parse_peer_list(bytes: &[u8], max: usize) -> Result<Vec<PeerId>> {
    if !bytes.is_ascii() {
        return Err(Error::Other("peer list is not ASCII".into()));
    }
    let mut out: Vec<PeerId> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let Some((&last, body)) = bytes.split_last() else {
        return Ok(out);
    };
    if last != b'\n' {
        return Err(Error::Other(
            "peer list: missing final newline on the last line".into(),
        ));
    }
    for (i, line) in body.split(|&b| b == b'\n').enumerate() {
        let n = i + 1;
        if line.len() != 64 {
            return Err(Error::Other(format!(
                "peer list line {n}: expected 64 hex chars, found {}",
                line.len()
            )));
        }
        let mut id = [0u8; 32];
        for (j, o) in id.iter_mut().enumerate() {
            let (hi, lo) = (hex_val(line[2 * j]), hex_val(line[2 * j + 1]));
            match (hi, lo) {
                (Some(h), Some(l)) => *o = (h << 4) | l,
                _ => {
                    return Err(Error::Other(format!(
                        "peer list line {n}: not lowercase hex"
                    )))
                }
            }
        }
        if out.len() >= max {
            return Err(Error::Other(format!(
                "peer list line {n}: more than {max} entries"
            )));
        }
        if !seen.insert(id) {
            return Err(Error::Other(format!("peer list line {n}: duplicate id")));
        }
        out.push(PeerId(id));
    }
    Ok(out)
}

/// Lowercase hex digit value (uppercase is rejected on purpose).
fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Inverse of [`parse_peer_list`] (each id as `{id}\n`, in the given order).
pub fn encode_peer_list(ids: &[PeerId]) -> Vec<u8> {
    let mut s = String::with_capacity(ids.len() * PEER_LINE_LEN);
    for id in ids {
        s.push_str(&id.to_string());
        s.push('\n');
    }
    s.into_bytes()
}

/// Read and strictly parse a peer-list file. Missing file → empty list.
/// Files larger than `max * 65` bytes are rejected before reading.
fn read_peer_list(path: &Path, max: usize) -> Result<Vec<PeerId>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(&format!("stat {}", path.display()), e)),
    };
    if meta.len() > (max * PEER_LINE_LEN) as u64 {
        return Err(Error::Other(format!(
            "{} is too large (more than {max} entries)",
            path.display()
        )));
    }
    let b = std::fs::read(path).map_err(|e| io(&format!("read {}", path.display()), e))?;
    parse_peer_list(&b, max).map_err(|e| Error::Other(format!("{}: {e}", path.display())))
}

impl IdentityStore {
    fn known_peers_path(&self) -> PathBuf {
        self.dir.join("known_peers")
    }
    fn seen_peers_path(&self) -> PathBuf {
        self.dir.join("seen_peers")
    }

    /// Verified root PeerIds from `<dir>/known_peers` (sorted ascending).
    /// A missing file means an empty list; a malformed or oversized file is an Err.
    pub fn load_known_peers(&self) -> Result<Vec<PeerId>> {
        read_peer_list(&self.known_peers_path(), MAX_KNOWN_PEERS)
    }

    /// Mark `root` verified. Ok(true) = added, Ok(false) = already present (no write).
    /// Err if the existing file is malformed or already holds `MAX_KNOWN_PEERS` entries.
    ///
    /// Writes are atomic; two simultaneous writers are last-writer-wins.
    pub fn add_known_peer(&self, root: &PeerId) -> Result<bool> {
        let mut ids = self.load_known_peers()?;
        if ids.contains(root) {
            return Ok(false);
        }
        if ids.len() >= MAX_KNOWN_PEERS {
            return Err(Error::Other(format!(
                "known_peers already holds the maximum of {MAX_KNOWN_PEERS} entries"
            )));
        }
        ids.push(root.clone());
        ids.sort_by_key(|p| p.0);
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        write_atomic(&self.known_peers_path(), &encode_peer_list(&ids))?;
        Ok(true)
    }

    /// Recently authenticated root PeerIds from `<dir>/seen_peers`, oldest first.
    /// A missing file means an empty list; a malformed file is an Err.
    pub fn load_seen_peers(&self) -> Result<Vec<PeerId>> {
        read_peer_list(&self.seen_peers_path(), MAX_SEEN_PEERS)
    }

    /// Record that `root` just authenticated: move or append it to the end, and
    /// drop the oldest while there are more than `MAX_SEEN_PEERS`. Never marks
    /// verified. A malformed `seen_peers` is treated as empty and overwritten
    /// (it is a convenience cache, not a trust store).
    pub fn note_seen_peer(&self, root: &PeerId) -> Result<()> {
        let mut ids = self.load_seen_peers().unwrap_or_default();
        ids.retain(|p| p != root);
        ids.push(root.clone());
        while ids.len() > MAX_SEEN_PEERS {
            ids.remove(0);
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| io("create dir", e))?;
        write_atomic(&self.seen_peers_path(), &encode_peer_list(&ids))
    }
}

/// The cert must be for this device, issued by `root`, with a valid signature
/// (expiry ignored: `not_after >= 1`, so `now = 0` never trips it).
fn check_device_consistency(
    device: &Keypair,
    cert: &DeviceCert,
    root: &PublicIdentity,
) -> Result<()> {
    if cert.device().peer_id() != device.peer_id() {
        return Err(Error::Crypto(
            "device.cert is for a different device key".into(),
        ));
    }
    if *cert.root() != root.peer_id() {
        return Err(Error::Crypto(
            "device.cert was not issued by the stored root".into(),
        ));
    }
    if !cert.verify(root, 0) {
        return Err(Error::Crypto("device.cert signature is invalid".into()));
    }
    Ok(())
}

/// Read a revocation file: `None` if absent; `Err` if oversized/unparsable.
fn read_revocation(path: &Path) -> Result<Option<RevocationList>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("stat revocation file", e)),
    };
    if meta.len() > MAX_REVOCATION_LIST_LEN as u64 {
        return Err(Error::Crypto("revocation file too large".into()));
    }
    let b = std::fs::read(path).map_err(|e| io("read revocation file", e))?;
    RevocationList::from_bytes(&b).map(Some)
}

/// Whether the file stem is a peer id: 64 lowercase hex characters.
fn well_named_rev(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| hex_val(b).is_some()))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(&format!("remove {}", path.display()), e)),
    }
}

/// Whether both parse as BIP39 mnemonics and are the same one.
fn same_mnemonic(a: &str, b: &str) -> bool {
    matches!(
        (bip39::Mnemonic::parse(a), bip39::Mnemonic::parse(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// Write durably via a synced temp file in the same directory, renamed into
/// place.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_with(path, bytes, &mut std::fs::File::sync_all)
}

/// [`write_atomic`] with the sync injected: it is called on the temp file, then
/// (Unix) on the parent directory after the rename.
fn write_atomic_with(
    path: &Path,
    bytes: &[u8],
    sync: &mut dyn FnMut(&std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let written = write_synced_0600(&tmp, bytes, sync)
        .map_err(|e| io(&format!("write {}", tmp.display()), e))
        .and_then(|()| std::fs::rename(&tmp, path).map_err(|e| io("rename into place", e)));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written?;
    #[cfg(unix)]
    {
        use std::io::ErrorKind::{InvalidInput, Unsupported};
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        match std::fs::File::open(parent).and_then(|dir| sync(&dir)) {
            Ok(()) => {}
            // The filesystem does not offer directory sync.
            Err(e) if matches!(e.kind(), InvalidInput | Unsupported) => {}
            Err(e) => return Err(io(&format!("sync {}", parent.display()), e)),
        }
    }
    Ok(())
}

// --- backends --------------------------------------------------------------

/// Whether to try the OS keychain (disabled by `LATTICE_STORAGE=age`).
fn keyring_enabled() -> bool {
    std::env::var("LATTICE_STORAGE")
        .map(|v| v != "age")
        .unwrap_or(true)
}

fn keyring_save(account: &str, mnemonic: &str) -> bool {
    keyring::Entry::new(KEYRING_SERVICE, account)
        .and_then(|e| e.set_password(mnemonic))
        .is_ok()
}

fn keyring_err(e: keyring::Error) -> Error {
    Error::Other(format!(
        "keyring access failed: {e} (set LATTICE_STORAGE=age to use the encrypted-file backend)"
    ))
}

fn keyring_load(account: &str) -> Result<Option<Zeroizing<String>>> {
    match keyring::Entry::new(KEYRING_SERVICE, account) {
        Ok(e) => map_keyring_get(e.get_password()),
        Err(e) => Err(keyring_err(e)),
    }
}

/// Delete a keyring entry; "no entry" is success, other errors are fatal.
fn keyring_delete(account: &str) -> Result<()> {
    match keyring::Entry::new(KEYRING_SERVICE, account) {
        Ok(e) => map_keyring_delete(e.delete_credential()),
        Err(e) => Err(keyring_err(e)),
    }
}

fn map_keyring_delete(r: std::result::Result<(), keyring::Error>) -> Result<()> {
    match r {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(keyring_err(e)),
    }
}

/// Map a keyring read: only "no entry" is `None`; every other error is fatal.
fn map_keyring_get(
    r: std::result::Result<String, keyring::Error>,
) -> Result<Option<Zeroizing<String>>> {
    match r {
        Ok(s) => Ok(Some(Zeroizing::new(s))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(keyring_err(e)),
    }
}

fn validate_passphrase(p: Zeroizing<String>) -> Result<Zeroizing<String>> {
    if p.trim().is_empty() {
        return Err(Error::Other("empty passphrase is not allowed".into()));
    }
    Ok(p)
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("LATTICE_PASSPHRASE") {
        return validate_passphrase(Zeroizing::new(p));
    }
    let p = validate_passphrase(Zeroizing::new(
        rpassword::prompt_password("Lattice identity passphrase: ")
            .map_err(|e| io("read passphrase", e))?,
    ))?;
    if confirm {
        let again = rpassword::prompt_password("Confirm passphrase: ")
            .map_err(|e| io("read passphrase", e))?;
        if *p != again {
            return Err(Error::Other("passphrases do not match".into()));
        }
    }
    Ok(p)
}

fn secret(p: &Zeroizing<String>) -> age::secrecy::SecretString {
    age::secrecy::SecretString::from(p.as_str().to_owned())
}

/// Encrypt a mnemonic for an age file.
fn age_encrypt(pass: &Zeroizing<String>, mnemonic: &str) -> Result<Vec<u8>> {
    let recipient = age::scrypt::Recipient::new(secret(pass));
    age::encrypt(&recipient, mnemonic.as_bytes())
        .map_err(|e| Error::Crypto(format!("age encrypt: {e}")))
}

/// Decrypt the bytes of an age file.
fn age_decrypt(pass: &Zeroizing<String>, ct: &[u8]) -> Result<Zeroizing<String>> {
    let identity = age::scrypt::Identity::new(secret(pass));
    let pt = age::decrypt(&identity, ct)
        .map_err(|e| Error::Crypto(format!("age decrypt (wrong passphrase?): {e}")))?;
    String::from_utf8(pt)
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto("stored identity is not valid UTF-8".into()))
}

fn io(ctx: &str, e: std::io::Error) -> Error {
    Error::Other(format!("{ctx}: {e}"))
}

/// Create `path` (mode 0600 on Unix), write `bytes` and sync them.
fn write_synced_0600(
    path: &Path,
    bytes: &[u8],
    sync: &mut dyn FnMut(&std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    sync(&f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_core::PeerId;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Force the age backend so tests never touch the OS keychain / dbus.
    fn with_age_env(dir: &Path) {
        std::env::set_var("LATTICE_STORAGE", "age");
        std::env::set_var("LATTICE_PASSPHRASE", "correct horse battery staple");
        std::env::set_var("LATTICE_DIR", dir);
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "lattice-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        with_age_env(&d);
        d
    }

    fn pid(n: u8) -> PeerId {
        PeerId([n; 32])
    }

    #[test]
    fn age_roundtrip_persists_identity() {
        let tmp = tmp_dir("store");
        let store = IdentityStore::with_dir(tmp.clone());

        let first = store.load_or_create(CryptoSuite::Hybrid).unwrap();
        assert!(first.created);
        assert_eq!(first.backend, StorageBackend::AgeFile);
        assert!(tmp.join("identity.age").exists());
        assert!(tmp.join("root.pub").exists());

        let again = store.load_or_create(CryptoSuite::Hybrid).unwrap();
        assert!(!again.created);
        assert_eq!(
            first.keypair.peer_id(),
            again.keypair.peer_id(),
            "stable identity"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn migrates_legacy_plaintext() {
        let tmp = tmp_dir("migrate");
        std::fs::create_dir_all(&tmp).unwrap();

        // Seed a legacy plaintext mnemonic from a throwaway identity.
        let original = Keypair::generate(CryptoSuite::Hybrid).unwrap();
        std::fs::write(tmp.join("identity"), original.mnemonic()).unwrap();

        let store = IdentityStore::with_dir(tmp.clone());
        let loaded = store.load_or_create(CryptoSuite::Hybrid).unwrap();
        assert!(loaded.migrated);
        assert_eq!(
            loaded.keypair.peer_id(),
            original.peer_id(),
            "migration preserves identity"
        );
        assert!(tmp.join("identity.age").exists(), "re-encrypted");
        assert!(
            !tmp.join("identity.legacy.bak").exists(),
            "no backup of the plaintext is kept"
        );
        assert!(!tmp.join("identity").exists(), "plaintext deleted");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn keyring_not_found_maps_to_none() {
        assert!(matches!(
            map_keyring_get(Err(keyring::Error::NoEntry)),
            Ok(None)
        ));
    }

    #[test]
    fn keyring_other_errors_are_fatal() {
        let r = map_keyring_get(Err(keyring::Error::Invalid("a".into(), "b".into())));
        assert!(r.is_err());
        assert!(map_keyring_delete(Err(keyring::Error::Invalid("a".into(), "b".into()))).is_err());
        assert!(map_keyring_delete(Err(keyring::Error::NoEntry)).is_ok());
    }

    #[test]
    fn keyring_success_maps_to_some() {
        assert!(matches!(map_keyring_get(Ok("words".into())), Ok(Some(_))));
    }

    fn failing_kr<R>(f: impl FnOnce(&Kr) -> R) -> R {
        let load = |_: &str| Err(Error::Other("boom".into()));
        let save = |_: &str, _: &str| false;
        let delete = |_: &str| Err(Error::Other("boom".into()));
        f(&Kr {
            enabled: true,
            load: &load,
            save: &save,
            delete: &delete,
        })
    }

    #[test]
    fn keyring_error_creates_nothing() {
        let tmp = tmp_dir("kr-err");
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = "backend = \"keyring\"\n";
        std::fs::write(tmp.join("config.toml"), cfg).unwrap();

        let store = IdentityStore::with_dir(tmp.clone());
        let r = failing_kr(|kr| store.load_or_create_with(CryptoSuite::Hybrid, kr));
        assert!(r.is_err());
        assert!(failing_kr(|kr| store.load_device_with(CryptoSuite::Hybrid, kr)).is_err());
        assert!(failing_kr(|kr| store.has_root_with(kr)).is_err());
        assert!(!tmp.join("identity.age").exists());
        assert!(!tmp.join("root.pub").exists());
        assert_eq!(
            std::fs::read_to_string(tmp.join("config.toml")).unwrap(),
            cfg
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn keyring_save_failure_is_fatal_no_age_fallback() {
        let tmp = tmp_dir("kr-save");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("config.toml"), "backend = \"keyring\"\n").unwrap();
        let store = IdentityStore::with_dir(tmp.clone());
        let load = |_: &str| Ok(None);
        let save = |_: &str, _: &str| false;
        let delete = |_: &str| Ok(());
        let kr = Kr {
            enabled: true,
            load: &load,
            save: &save,
            delete: &delete,
        };
        let root = Keypair::generate(CryptoSuite::Classical).unwrap();
        assert!(store
            .provision_device_with(&root, CryptoSuite::Classical, 100, &kr)
            .is_err());
        assert!(!tmp.join("device.age").exists());
        assert!(!tmp.join("device.cert").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn device_roundtrip_and_forget_import() {
        let tmp = tmp_dir("device");
        let store = IdentityStore::with_dir(tmp.clone());
        let root = store.load_or_create(CryptoSuite::Hybrid).unwrap();
        let phrase = root.keypair.mnemonic().to_string();
        assert!(store.load_device(CryptoSuite::Hybrid).unwrap().is_none());
        let dev = store
            .provision_device(&root.keypair, CryptoSuite::Hybrid, 5000)
            .unwrap();
        assert!(tmp.join("device.age").exists());
        assert!(tmp.join("device.cert").exists());
        assert!(tmp.join("root.pub").exists());
        let back = store.load_device(CryptoSuite::Hybrid).unwrap().unwrap();
        assert_eq!(back.keypair.peer_id(), dev.keypair.peer_id());
        assert_eq!(back.cert.to_bytes(), dev.cert.to_bytes());
        assert_eq!(back.root.peer_id(), root.keypair.peer_id());

        assert!(store.has_root().unwrap());
        store.forget_root().unwrap();
        assert!(!store.has_root().unwrap());
        assert!(store.load_root(CryptoSuite::Hybrid).unwrap().is_none());
        assert!(!tmp.join("identity.age").exists());
        assert!(store.load_device(CryptoSuite::Hybrid).unwrap().is_some());
        assert!(store.load_or_create(CryptoSuite::Hybrid).is_err());
        assert!(!tmp.join("identity.age").exists());

        let other = Keypair::generate(CryptoSuite::Hybrid).unwrap();
        assert!(store
            .import_root(CryptoSuite::Hybrid, other.mnemonic())
            .is_err());
        assert!(store
            .import_root(CryptoSuite::Hybrid, "not a phrase")
            .is_err());
        let r = store.import_root(CryptoSuite::Hybrid, &phrase).unwrap();
        assert_eq!(r.keypair.peer_id(), root.keypair.peer_id());
        assert!(store.has_root().unwrap());
        assert!(store.import_root(CryptoSuite::Hybrid, &phrase).is_ok());
        assert!(store.load_root(CryptoSuite::Hybrid).unwrap().is_some());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn forget_root_requires_device() {
        let tmp = tmp_dir("forget-nodev");
        let store = IdentityStore::with_dir(tmp.clone());
        store.load_or_create(CryptoSuite::Classical).unwrap();
        assert!(store.forget_root().is_err());
        assert!(store.load_root(CryptoSuite::Classical).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// An age-file store with a root and a device.
    fn age_store_with_device(tag: &str) -> (PathBuf, IdentityStore) {
        let tmp = tmp_dir(tag);
        let store = IdentityStore::with_dir(tmp.clone());
        let root = store.load_or_create(CryptoSuite::Classical).unwrap();
        store
            .provision_device(&root.keypair, CryptoSuite::Classical, 5000)
            .unwrap();
        assert!(tmp.join("identity.age").exists());
        (tmp, store)
    }

    /// Run `forget_root_with` with a recording `Kr` whose delete returns
    /// `delete_err` (as a message) or Ok. Returns the result and the accounts deleted.
    fn forget_with(
        store: &IdentityStore,
        keyring_on: bool,
        delete_err: Option<&str>,
    ) -> (Result<()>, Vec<String>) {
        let deleted = std::cell::RefCell::new(Vec::<String>::new());
        let load = |_: &str| Ok(Some(Zeroizing::new("x".to_string())));
        let save = |_: &str, _: &str| true;
        let delete = |a: &str| {
            deleted.borrow_mut().push(a.to_string());
            match delete_err {
                Some(m) => Err(Error::Other(m.to_string())),
                None => Ok(()),
            }
        };
        let r = store.forget_root_with(&Kr {
            enabled: keyring_on,
            load: &load,
            save: &save,
            delete: &delete,
        });
        let d = deleted.borrow().clone();
        (r, d)
    }

    #[test]
    fn forget_root_age_with_keyring_deletes_entry() {
        let (tmp, store) = age_store_with_device("forget-age-kr");
        let (r, deleted) = forget_with(&store, true, None);
        r.unwrap();
        assert_eq!(deleted, vec![store.account(Slot::Root).unwrap()]);
        assert!(!tmp.join("identity.age").exists());
        assert!(tmp.join("device.age").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn forget_root_age_keyring_error_still_removes_file() {
        let (tmp, store) = age_store_with_device("forget-age-kr-err");
        let (r, deleted) = forget_with(&store, true, Some("locked"));
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("identity-mnemonic") && msg.contains("locked"),
            "{msg}"
        );
        assert_eq!(deleted.len(), 1);
        assert!(!tmp.join("identity.age").exists());
        assert!(tmp.join("device.age").exists());
        assert!(tmp.join("device.cert").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn forget_root_age_without_keyring_never_deletes() {
        let (tmp, store) = age_store_with_device("forget-age-nokr");
        let (r, deleted) = forget_with(&store, false, Some("must not be called"));
        r.unwrap();
        assert!(deleted.is_empty());
        assert!(!tmp.join("identity.age").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn forget_root_keyring_backend_delete_error_is_err() {
        let (tmp, store) = age_store_with_device("forget-kr-backend");
        std::fs::write(tmp.join("config.toml"), "backend = \"keyring\"\n").unwrap();
        let (r, deleted) = forget_with(&store, true, Some("boom"));
        assert!(r.is_err());
        assert_eq!(deleted.len(), 1);
        // unchanged behaviour: the keyring delete runs (and fails) before any file is removed
        assert!(tmp.join("identity.age").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn legacy_root_only_store_keeps_root_when_device_added() {
        let tmp = tmp_dir("legacy-root");
        let store = IdentityStore::with_dir(tmp.clone());
        let root = store.load_or_create(CryptoSuite::Hybrid).unwrap();
        assert!(store.load_device(CryptoSuite::Hybrid).unwrap().is_none());
        store
            .provision_device(&root.keypair, CryptoSuite::Hybrid, 5000)
            .unwrap();
        let again = store.load_root(CryptoSuite::Hybrid).unwrap().unwrap();
        assert_eq!(again.keypair.peer_id(), root.keypair.peer_id());
        assert!(store.load_device(CryptoSuite::Hybrid).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_device_rejects_mismatched_cert() {
        let tmp = tmp_dir("bad-cert");
        let store = IdentityStore::with_dir(tmp.clone());
        let root = store.load_or_create(CryptoSuite::Classical).unwrap();
        store
            .provision_device(&root.keypair, CryptoSuite::Classical, 5000)
            .unwrap();
        // Cert for another device under the same root.
        let other_dev = Keypair::generate(CryptoSuite::Classical).unwrap();
        let c = root
            .keypair
            .authorize_device(other_dev.public(), 5000)
            .unwrap();
        std::fs::write(tmp.join("device.cert"), c.to_bytes()).unwrap();
        assert!(store.load_device(CryptoSuite::Classical).is_err());
        // Cert from another root for the right device is also rejected.
        let r2 = Keypair::generate(CryptoSuite::Classical).unwrap();
        let d = store
            .provision_device(&root.keypair, CryptoSuite::Classical, 5000)
            .unwrap();
        let bad = r2.authorize_device(d.keypair.public(), 5000).unwrap();
        std::fs::write(tmp.join("device.cert"), bad.to_bytes()).unwrap();
        assert!(store.load_device(CryptoSuite::Classical).is_err());
        // store_device validates before writing.
        let d = Keypair::generate(CryptoSuite::Classical).unwrap();
        let wrong = Keypair::generate(CryptoSuite::Classical).unwrap();
        let cert = root.keypair.authorize_device(wrong.public(), 5).unwrap();
        assert!(store
            .store_device(&d, &cert, root.keypair.public())
            .is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn revocation_files_roundtrip() {
        let tmp = tmp_dir("revocation");
        let store = IdentityStore::with_dir(tmp.clone());
        assert!(store.load_revocation().unwrap().is_none());
        let root = Keypair::generate(CryptoSuite::Classical).unwrap();
        let l1 = root.revoke_devices(1, 0, &[pid(1)]).unwrap();
        store.store_revocation(&l1).unwrap();
        assert_eq!(
            store.load_revocation().unwrap().unwrap().to_bytes(),
            l1.to_bytes()
        );
        std::fs::write(tmp.join("revocation.bin"), b"junk").unwrap();
        assert!(store.load_revocation().is_err());

        assert!(store.load_peer_revocations().unwrap().is_empty());
        let l2 = root.revoke_devices(2, 0, &[pid(1), pid(2)]).unwrap();
        assert!(store.store_peer_revocation(&l1).unwrap());
        assert!(!store.store_peer_revocation(&l1).unwrap());
        assert!(store.store_peer_revocation(&l2).unwrap());
        assert!(!store.store_peer_revocation(&l1).unwrap());
        std::fs::write(tmp.join("peers").join("garbage.rev"), b"junk").unwrap();
        let loaded = store.load_peer_revocations().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].seq(), 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn peer_revocation_cap() {
        let tmp = tmp_dir("peer-cap");
        let store = IdentityStore::with_dir(tmp.clone());
        std::fs::create_dir_all(tmp.join("peers")).unwrap();
        for i in 0..MAX_PEER_REVOCATIONS {
            std::fs::write(tmp.join("peers").join(format!("{i:064x}.rev")), b"x").unwrap();
        }
        let root = Keypair::generate(CryptoSuite::Classical).unwrap();
        let l = root.revoke_devices(1, 0, &[]).unwrap();
        // The unparsable files are unprotected, so one makes room.
        assert!(store.store_peer_revocation(&l).unwrap());
        assert_eq!(store.load_peer_revocations().unwrap().len(), 1);
        let files = std::fs::read_dir(tmp.join("peers")).unwrap().count();
        assert_eq!(files, MAX_PEER_REVOCATIONS);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn pid2(n: u16) -> PeerId {
        let mut b = [0u8; 32];
        b[0] = (n >> 8) as u8;
        b[1] = n as u8;
        b[31] = 7;
        PeerId(b)
    }

    #[test]
    fn peer_list_round_trips_in_order() {
        for ids in [vec![], vec![pid(1)], vec![pid(9), pid(2), pid(5), pid(7)]] {
            assert_eq!(parse_peer_list(&encode_peer_list(&ids), 16).unwrap(), ids);
        }
    }

    #[test]
    fn peer_list_rejects_malformed_input() {
        // Hex letters, so that upper-casing actually changes the line.
        let good = format!("{}\n", pid(0xab));
        assert!(parse_peer_list(good.as_bytes(), 4).is_ok());
        let upper = good.to_uppercase();
        let two = format!("{good}{}\n", pid(2));
        let cases: Vec<Vec<u8>> = vec![
            "é\n".as_bytes().to_vec(),
            upper.into_bytes(),
            b"0101\n".to_vec(),
            format!("{}0\n", pid(1)).into_bytes(),
            good.trim_end().as_bytes().to_vec(),
            format!("{good}\n").into_bytes(),
            b"\n".to_vec(),
            good.replace('\n', "\r\n").into_bytes(),
            format!(" {good}").into_bytes(),
            format!("{} \n", pid(1)).into_bytes(),
            format!("{good}{good}").into_bytes(),
        ];
        for c in &cases {
            assert!(
                parse_peer_list(c, 4).is_err(),
                "{:?}",
                String::from_utf8_lossy(c)
            );
        }
        assert_eq!(parse_peer_list(two.as_bytes(), 2).unwrap().len(), 2);
        assert!(parse_peer_list(two.as_bytes(), 1).is_err());
        let msg = parse_peer_list(format!("{good}zz\n").as_bytes(), 4)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("line 2"), "{msg}");
    }

    #[test]
    fn peer_list_max_boundary() {
        let ids: Vec<PeerId> = (0..5).map(pid2).collect();
        assert_eq!(
            parse_peer_list(&encode_peer_list(&ids), 5).unwrap().len(),
            5
        );
        assert!(parse_peer_list(&encode_peer_list(&ids), 4).is_err());
    }

    #[test]
    fn peer_list_constants() {
        assert_eq!(MAX_KNOWN_PEERS, 1024);
        assert_eq!(MAX_SEEN_PEERS, 64);
    }

    #[test]
    fn known_peers_add_load_and_sort() {
        let tmp = tmp_dir("known");
        let store = IdentityStore::with_dir(tmp.clone());
        assert_eq!(store.load_known_peers().unwrap(), vec![]);
        assert!(store.add_known_peer(&pid(5)).unwrap());
        assert!(!store.add_known_peer(&pid(5)).unwrap());
        assert_eq!(store.load_known_peers().unwrap(), vec![pid(5)]);
        let raw = std::fs::read(tmp.join("known_peers")).unwrap();
        assert_eq!(
            parse_peer_list(&raw, MAX_KNOWN_PEERS).unwrap(),
            vec![pid(5)]
        );
        for n in [9u8, 1, 7, 3] {
            store.add_known_peer(&pid(n)).unwrap();
        }
        assert_eq!(
            store.load_known_peers().unwrap(),
            vec![pid(1), pid(3), pid(5), pid(7), pid(9)]
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn known_peers_corrupt_file_fails_closed() {
        let tmp = tmp_dir("known-bad");
        std::fs::create_dir_all(&tmp).unwrap();
        let bad = format!("{}\n", pid(0xab)).to_uppercase().into_bytes();
        std::fs::write(tmp.join("known_peers"), &bad).unwrap();
        let store = IdentityStore::with_dir(tmp.clone());
        assert!(store.load_known_peers().is_err());
        assert!(store.add_known_peer(&pid(1)).is_err());
        assert_eq!(std::fs::read(tmp.join("known_peers")).unwrap(), bad);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn known_peers_full_file_rejects_add() {
        let tmp = tmp_dir("known-full");
        std::fs::create_dir_all(&tmp).unwrap();
        let ids: Vec<PeerId> = (0..MAX_KNOWN_PEERS as u16).map(pid2).collect();
        let bytes = encode_peer_list(&ids);
        std::fs::write(tmp.join("known_peers"), &bytes).unwrap();
        let store = IdentityStore::with_dir(tmp.clone());
        assert_eq!(store.load_known_peers().unwrap().len(), MAX_KNOWN_PEERS);
        let e = store.add_known_peer(&pid2(60000)).unwrap_err().to_string();
        assert!(e.contains("1024"), "{e}");
        assert_eq!(std::fs::read(tmp.join("known_peers")).unwrap(), bytes);
        // Already-present ids are still reported as such.
        assert!(!store.add_known_peer(&pid2(3)).unwrap());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn seen_peers_bounded_oldest_first() {
        let tmp = tmp_dir("seen");
        let store = IdentityStore::with_dir(tmp.clone());
        assert_eq!(store.load_seen_peers().unwrap(), vec![]);
        for n in 0..70u16 {
            store.note_seen_peer(&pid2(n)).unwrap();
        }
        let seen = store.load_seen_peers().unwrap();
        assert_eq!(seen.len(), MAX_SEEN_PEERS);
        assert_eq!(seen[0], pid2(6));
        assert_eq!(seen[MAX_SEEN_PEERS - 1], pid2(69));
        store.note_seen_peer(&pid2(10)).unwrap();
        let seen = store.load_seen_peers().unwrap();
        assert_eq!(seen.len(), MAX_SEEN_PEERS);
        assert_eq!(seen.last().unwrap(), &pid2(10));
        assert_eq!(seen.iter().filter(|p| **p == pid2(10)).count(), 1);
        assert!(!tmp.join("known_peers").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn seen_peers_corrupt_file_is_replaced_and_known_untouched() {
        let tmp = tmp_dir("seen-bad");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("seen_peers"), b"garbage").unwrap();
        let store = IdentityStore::with_dir(tmp.clone());
        assert!(store.load_seen_peers().is_err());
        store.note_seen_peer(&pid(4)).unwrap();
        assert_eq!(store.load_seen_peers().unwrap(), vec![pid(4)]);
        assert!(!tmp.join("known_peers").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // --- keychain and durable writes (in-memory keychain) ------------------

    const C: CryptoSuite = CryptoSuite::Classical;
    const OLD_ROOT: &str = KEYRING_USER;
    const OLD_DEVICE: &str = KEYRING_DEVICE_USER;
    const KEYRING_CONFIG: &str = "backend = \"keyring\"\n";

    /// A map-backed keychain that records what is saved and deleted.
    #[derive(Default)]
    struct Fake {
        entries: RefCell<HashMap<String, String>>,
        saves: RefCell<Vec<String>>,
        deletes: RefCell<Vec<String>>,
        fail_save: Cell<bool>,
        garble_save: Cell<bool>,
    }

    impl Fake {
        fn with<R>(&self, f: impl FnOnce(&Kr) -> R) -> R {
            let load = |a: &str| Ok(self.get(a).map(Zeroizing::new));
            let save = |a: &str, v: &str| {
                self.saves.borrow_mut().push(a.to_string());
                if self.fail_save.get() {
                    return false;
                }
                let v = if self.garble_save.get() { "x" } else { v };
                self.put(a, v);
                true
            };
            let delete = |a: &str| {
                self.deletes.borrow_mut().push(a.to_string());
                self.entries.borrow_mut().remove(a);
                Ok(())
            };
            f(&Kr {
                enabled: true,
                load: &load,
                save: &save,
                delete: &delete,
            })
        }
        fn get(&self, account: &str) -> Option<String> {
            self.entries.borrow().get(account).cloned()
        }
        fn put(&self, account: &str, value: &str) {
            let mut entries = self.entries.borrow_mut();
            entries.insert(account.to_string(), value.to_string());
        }
        fn take(&self, account: &str) -> String {
            self.entries.borrow_mut().remove(account).unwrap()
        }
        fn snapshot(&self) -> HashMap<String, String> {
            self.entries.borrow().clone()
        }
        fn clear_log(&self) {
            self.saves.borrow_mut().clear();
            self.deletes.borrow_mut().clear();
        }
        fn assert_no_writes(&self) {
            assert!(self.saves.borrow().is_empty(), "{:?}", self.saves);
            assert!(self.deletes.borrow().is_empty(), "{:?}", self.deletes);
        }
    }

    /// A keyring store with a root and a device under its own accounts.
    struct Seeded {
        dir: PathBuf,
        store: IdentityStore,
        kr: Fake,
        root: Keypair,
        device: PeerId,
    }

    impl Seeded {
        fn new(tag: &str, suite: CryptoSuite) -> Self {
            let dir = tmp_dir(tag);
            let store = IdentityStore::with_dir(dir.clone());
            let kr = Fake::default();
            let (root, device) = kr.with(|k| {
                let root = store.load_or_create_with(suite, k).unwrap();
                assert_eq!(root.backend, StorageBackend::Keyring);
                let device = store
                    .provision_device_with(&root.keypair, suite, 5000, k)
                    .unwrap();
                (root.keypair, device.keypair.peer_id())
            });
            kr.clear_log();
            Self {
                dir,
                store,
                kr,
                root,
                device,
            }
        }

        /// Both secrets under the names without a store suffix.
        fn old_names(tag: &str, suite: CryptoSuite) -> Self {
            let s = Self::new(tag, suite);
            for (slot, old) in [(Slot::Root, OLD_ROOT), (Slot::Device, OLD_DEVICE)] {
                let phrase = s.kr.take(&s.account(slot));
                s.kr.put(old, &phrase);
            }
            s
        }

        fn account(&self, slot: Slot) -> String {
            self.store.account(slot).unwrap()
        }

        fn root_id(&self) -> Option<PeerId> {
            let loaded = self.kr.with(|k| self.store.load_root_with(C, k));
            loaded.unwrap().map(|r| r.keypair.peer_id())
        }

        fn device_id(&self) -> Option<PeerId> {
            let loaded = self.kr.with(|k| self.store.load_device_with(C, k));
            loaded.unwrap().map(|d| d.keypair.peer_id())
        }
    }

    /// Every entry of a flat directory with its contents (`None`: a directory).
    fn dir_contents(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| {
                let bytes = std::fs::read(&p).ok();
                (p, bytes)
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn bad_config_is_an_error_before_any_keychain_write() {
        let cases = [Some("{{garbage"), Some(""), Some("backend = \"x\"\n"), None];
        for case in cases {
            let s = Seeded::new("bad-config", C);
            let config = s.dir.join("config.toml");
            std::fs::remove_file(&config).unwrap();
            match case {
                Some(text) => std::fs::write(&config, text).unwrap(),
                None => std::fs::create_dir(&config).unwrap(),
            }
            let files = dir_contents(&s.dir);
            let entries = s.kr.snapshot();
            let (st, root) = (&s.store, &s.root);
            let dev = Keypair::generate(C).unwrap();
            let cert = root.authorize_device(dev.public(), 5000).unwrap();
            let errors = s.kr.with(|k| {
                [
                    st.load_or_create_with(C, k).err(),
                    st.load_root_with(C, k).err(),
                    st.has_root_with(k).err(),
                    st.load_device_with(C, k).err(),
                    st.import_root_with(C, root.mnemonic(), k).err(),
                    st.store_device_with(&dev, &cert, root.public(), k).err(),
                    st.provision_device_with(root, C, 5000, k).err(),
                    st.forget_root_with(k).err(),
                ]
            });
            for (i, e) in errors.into_iter().enumerate() {
                let msg = e.unwrap_or_else(|| panic!("{case:?}: call {i} passed"));
                assert!(msg.to_string().contains("config.toml"), "{msg}");
            }
            s.kr.assert_no_writes();
            assert_eq!(s.kr.snapshot(), entries);
            assert_eq!(dir_contents(&s.dir), files);
            let _ = std::fs::remove_dir_all(&s.dir);
        }
    }

    #[test]
    fn write_atomic_syncs_the_temp_file_then_the_directory() {
        let tmp = tmp_dir("atomic");
        std::fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("f");
        std::fs::write(&target, b"old").unwrap();
        let mut calls = Vec::new();
        write_atomic_with(&target, b"new", &mut |f: &std::fs::File| {
            calls.push((f.metadata()?.is_dir(), std::fs::read(&target)?));
            Ok(())
        })
        .unwrap();
        let mut want = vec![(false, b"old".to_vec())];
        if cfg!(unix) {
            want.push((true, b"new".to_vec()));
        }
        assert_eq!(calls, want);

        let failed = write_atomic_with(&target, b"newer", &mut |_: &std::fs::File| {
            Err(std::io::Error::other("sync failed"))
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!tmp.join("f.tmp").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_errors_are_fatal_unless_unsupported() {
        use std::io::ErrorKind;
        let tmp = tmp_dir("dir-sync");
        std::fs::create_dir_all(&tmp).unwrap();
        for (kind, ok) in [
            (ErrorKind::Unsupported, true),
            (ErrorKind::InvalidInput, true),
            (ErrorKind::PermissionDenied, false),
        ] {
            let r = write_atomic_with(&tmp.join("f"), b"x", &mut |f: &std::fs::File| {
                if f.metadata()?.is_dir() {
                    return Err(kind.into());
                }
                Ok(())
            });
            assert_eq!(r.is_ok(), ok, "{kind:?}");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn account_name_is_derived_from_the_canonical_directory() {
        let (a, b) = (tmp_dir("account-a"), tmp_dir("account-b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let store = IdentityStore::with_dir(a.clone());

        let path = std::fs::canonicalize(&a).unwrap();
        let mut input = b"lattice-keychain-account-v1".to_vec();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            input.extend_from_slice(path.as_os_str().as_bytes());
        }
        #[cfg(not(unix))]
        input.extend_from_slice(path.to_string_lossy().as_bytes());
        let hex = blake3::hash(&input).to_hex();
        let root = store.account(Slot::Root).unwrap();
        assert_eq!(root, format!("identity-mnemonic-{hex}"));
        let device = store.account(Slot::Device).unwrap();
        assert_eq!(device, format!("device-mnemonic-{hex}"));
        let other = IdentityStore::with_dir(b.clone());
        assert_ne!(other.account(Slot::Root).unwrap(), root);

        #[cfg(unix)]
        {
            let link = tmp_dir("account-link");
            std::os::unix::fs::symlink(&a, &link).unwrap();
            let linked = IdentityStore::with_dir(link.clone());
            assert_eq!(linked.account(Slot::Root).unwrap(), root);
            let _ = std::fs::remove_file(&link);
        }
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn old_name_secrets_are_moved_on_load() {
        for suite in [C, CryptoSuite::Hybrid] {
            let s = Seeded::old_names("move", suite);
            let before = s.kr.snapshot();
            assert!(s.kr.with(|k| s.store.has_root_with(k)).unwrap());
            s.kr.assert_no_writes();
            assert_eq!(s.kr.snapshot(), before);

            let dev = s.kr.with(|k| s.store.load_device_with(suite, k));
            assert_eq!(dev.unwrap().unwrap().keypair.peer_id(), s.device);
            let root = s.kr.with(|k| s.store.load_root_with(suite, k));
            assert_eq!(root.unwrap().unwrap().keypair.peer_id(), s.root.peer_id());

            let want = HashMap::from([
                (s.account(Slot::Root), before[OLD_ROOT].clone()),
                (s.account(Slot::Device), before[OLD_DEVICE].clone()),
            ]);
            assert_eq!(s.kr.snapshot(), want);
            let _ = std::fs::remove_dir_all(&s.dir);
        }
    }

    #[test]
    fn a_failed_move_keeps_the_old_entry() {
        for garble in [false, true] {
            let s = Seeded::old_names("move-fail", C);
            let before = s.kr.snapshot();
            s.kr.fail_save.set(!garble);
            s.kr.garble_save.set(garble);
            // Twice: the next load must still find the right secret.
            for _ in 0..2 {
                assert_eq!(s.device_id(), Some(s.device.clone()));
                assert_eq!(s.root_id(), Some(s.root.peer_id()));
                assert_eq!(s.kr.snapshot(), before, "garble: {garble}");
            }
            let _ = std::fs::remove_dir_all(&s.dir);
        }
    }

    #[test]
    fn an_old_name_root_of_another_store_is_ignored() {
        let s = Seeded::old_names("foreign-root", C);
        s.kr.put(OLD_ROOT, Keypair::generate(C).unwrap().mnemonic());
        let before = s.kr.snapshot();
        assert!(!s.kr.with(|k| s.store.has_root_with(k)).unwrap());
        assert_eq!(s.root_id(), None);
        let e = s.kr.with(|k| s.store.load_or_create_with(C, k));
        let msg = e.err().unwrap().to_string();
        assert!(msg.contains("import-root"), "{msg}");
        s.kr.assert_no_writes();
        assert_eq!(s.kr.snapshot(), before);
        assert!(!s.dir.join("identity.age").exists());
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn an_old_name_device_of_another_store_is_ignored() {
        let s = Seeded::old_names("foreign-device", C);
        s.kr.put(OLD_DEVICE, Keypair::generate(C).unwrap().mnemonic());
        let before = s.kr.snapshot();
        assert_eq!(s.device_id(), None);
        s.kr.assert_no_writes();
        assert_eq!(s.kr.snapshot(), before);
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn a_second_store_gets_its_own_identity() {
        let first = Seeded::old_names("first", C);
        let before = first.kr.snapshot();
        let dir = tmp_dir("second");
        let second = IdentityStore::with_dir(dir.clone());
        let made = first.kr.with(|k| second.load_or_create_with(C, k)).unwrap();
        assert!(made.created);
        assert_ne!(made.keypair.peer_id(), first.root.peer_id());
        let account = second.account(Slot::Root).unwrap();
        assert_eq!(*first.kr.saves.borrow(), vec![account]);
        assert!(first.kr.deletes.borrow().is_empty());
        for old in [OLD_ROOT, OLD_DEVICE] {
            assert_eq!(first.kr.get(old).as_ref(), Some(&before[old]));
        }
        let again = first.kr.with(|k| second.load_root_with(C, k)).unwrap();
        assert_eq!(again.unwrap().keypair.peer_id(), made.keypair.peer_id());
        assert_eq!(first.root_id(), Some(first.root.peer_id()));
        let _ = std::fs::remove_dir_all(&first.dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_keyring_store_without_public_files_moves_on_the_second_load() {
        let dir = tmp_dir("no-root-pub");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), KEYRING_CONFIG).unwrap();
        let store = IdentityStore::with_dir(dir.clone());
        let root = Keypair::generate(C).unwrap();
        let kr = Fake::default();
        kr.put(OLD_ROOT, root.mnemonic());
        kr.put(OLD_DEVICE, Keypair::generate(C).unwrap().mnemonic());
        let account = store.account(Slot::Root).unwrap();

        // The old device name is not read without something to compare with.
        assert!(kr.with(|k| store.load_device_with(C, k)).unwrap().is_none());
        let first = kr.with(|k| store.load_root_with(C, k)).unwrap().unwrap();
        assert_eq!(first.keypair.peer_id(), root.peer_id());
        assert!(dir.join("root.pub").exists());
        kr.assert_no_writes();

        let next = kr.with(|k| store.load_root_with(C, k)).unwrap().unwrap();
        assert_eq!(next.keypair.peer_id(), root.peer_id());
        assert_eq!(kr.get(&account).as_deref(), Some(root.mnemonic()));
        assert_eq!(kr.get(OLD_ROOT), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_different_root_entry_is_never_overwritten() {
        for config in [None, Some(KEYRING_CONFIG)] {
            let dir = tmp_dir("root-overwrite");
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(text) = config {
                std::fs::write(dir.join("config.toml"), text).unwrap();
            }
            let store = IdentityStore::with_dir(dir.clone());
            let account = store.account(Slot::Root).unwrap();
            let held = Keypair::generate(C).unwrap();
            let new = Keypair::generate(C).unwrap();
            let kr = Fake::default();
            kr.put(&account, held.mnemonic());
            let r = kr.with(|k| store.persist_slot(Slot::Root, new.mnemonic(), k));
            let msg = r.unwrap_err().to_string();
            assert!(msg.contains(&account), "{msg}");
            kr.assert_no_writes();
            assert_eq!(kr.get(&account).as_deref(), Some(held.mnemonic()));
            assert!(!dir.join("identity.age").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn only_a_device_matching_the_cert_is_replaced() {
        for keep_config in [true, false] {
            let s = Seeded::new("device-overwrite", C);
            if !keep_config {
                std::fs::remove_file(s.dir.join("config.toml")).unwrap();
            }
            let account = s.account(Slot::Device);
            let store_new = || {
                let dev = Keypair::generate(C).unwrap();
                let cert = s.root.authorize_device(dev.public(), 5000).unwrap();
                let r =
                    s.kr.with(|k| s.store.store_device_with(&dev, &cert, s.root.public(), k));
                (dev, r)
            };

            let (dev, r) = store_new();
            r.unwrap();
            assert_eq!(s.kr.get(&account).as_deref(), Some(dev.mnemonic()));

            let other = Keypair::generate(C).unwrap();
            s.kr.put(&account, other.mnemonic());
            s.kr.clear_log();
            let files = dir_contents(&s.dir);
            let msg = store_new().1.unwrap_err().to_string();
            assert!(msg.contains(&account), "{msg}");
            s.kr.assert_no_writes();
            assert_eq!(dir_contents(&s.dir), files);
            assert!(!s.dir.join("device.age").exists());
            let _ = std::fs::remove_dir_all(&s.dir);
        }
    }

    #[test]
    fn forget_root_deletes_an_old_name_root_only_if_it_belongs() {
        for belongs in [true, false] {
            let s = Seeded::new("forget-old", C);
            let other = Keypair::generate(C).unwrap();
            let old = if belongs { &s.root } else { &other };
            s.kr.put(OLD_ROOT, old.mnemonic());
            s.kr.with(|k| s.store.forget_root_with(k)).unwrap();
            assert_eq!(s.kr.get(&s.account(Slot::Root)), None);
            let left = (!belongs).then(|| other.mnemonic().to_string());
            assert_eq!(s.kr.get(OLD_ROOT), left);
            assert!(s.kr.get(&s.account(Slot::Device)).is_some());
            let _ = std::fs::remove_dir_all(&s.dir);
        }
    }

    // --- age file format ----------------------------------------------------

    /// An age file written by age 0.11.5 the way `age_save` writes it, but
    /// with work factor 10. Never regenerate it: stores in use hold such files.
    const AGE_0_11_FIXTURE_HEX: &str = concat!(
        "6167652d656e6372797074696f6e2e6f72672f76310a2d3e2073637279707420",
        "5078425a4b3966382f3479714c437234397547632b772031300a734d7839626b",
        "5946416b696b6c34426b4146534f524f714e5962416b2b7a392f3261796e704f",
        "6f6579724d0a2d2d2d20744f492f2b57642f55302b6c2b7842684c544a334175",
        "4d6141676d766b3068477a6c6c6e4179412b494d490a2de5cb678f0bd9e62c23",
        "d6e56e30666d67329d2f0300dfaed66b055e8e6d98092c04edad23c9ecf10ae0",
        "43fa12c238ee1f6ade2fa03ef273e1e8aa5e2ca8f8be3277a78e9faceb72a666",
        "93beda4510d5ce2c42eb85b5d7e0a548bfd67d6b8f486daa640beff5f839fc5e",
        "df6bf68ad418338d06b30df2eb97e32c69f349",
    );
    const AGE_0_11_FIXTURE_SHA256: &str =
        "63e0b38c4a2c94135a3be6f5a8aa80b23c29cb4c78582e7a3723e983022b3a0b";
    const AGE_FIXTURE_PASSPHRASE: &str = "lattice fixture passphrase";
    const AGE_FIXTURE_PLAINTEXT: &str = "abandon abandon abandon abandon abandon abandon \
                                         abandon abandon abandon abandon abandon about";

    fn unhex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "odd hex length");
        s.as_bytes()
            .chunks(2)
            .map(|c| (hex_val(c[0]).unwrap() << 4) | hex_val(c[1]).unwrap())
            .collect()
    }

    fn zeroizing(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn age_0_11_file_still_opens() {
        use sha2::{Digest, Sha256};
        let file = unhex(AGE_0_11_FIXTURE_HEX);
        assert_eq!(file.len(), 275);
        assert_eq!(
            Sha256::digest(&file).as_slice(),
            unhex(AGE_0_11_FIXTURE_SHA256)
        );
        let phrase = age_decrypt(&zeroizing(AGE_FIXTURE_PASSPHRASE), &file).unwrap();
        assert_eq!(phrase.as_str(), AGE_FIXTURE_PLAINTEXT);
    }

    #[test]
    fn age_0_11_file_rejects_a_wrong_passphrase() {
        let file = unhex(AGE_0_11_FIXTURE_HEX);
        match age_decrypt(&zeroizing("not the fixture passphrase"), &file) {
            Err(Error::Crypto(m)) => {
                assert!(m.starts_with("age decrypt (wrong passphrase?): "), "{m}")
            }
            other => panic!("expected a crypto error, got {other:?}"),
        }
    }

    #[test]
    fn age_encrypt_then_decrypt_round_trips() {
        let pass = zeroizing(AGE_FIXTURE_PASSPHRASE);
        let ct = age_encrypt(&pass, AGE_FIXTURE_PLAINTEXT).unwrap();
        assert!(ct.starts_with(b"age-encryption.org/v1\n"));
        let back = age_decrypt(&pass, &ct).unwrap();
        assert_eq!(back.as_str(), AGE_FIXTURE_PLAINTEXT);
    }

    #[test]
    fn passphrase_validation() {
        for bad in ["", "   ", "\t\n"] {
            assert!(validate_passphrase(Zeroizing::new(bad.to_string())).is_err());
        }
        for good in ["correct horse battery staple", " x "] {
            let v = validate_passphrase(Zeroizing::new(good.to_string())).unwrap();
            assert_eq!(v.as_str(), good);
        }
    }
}
