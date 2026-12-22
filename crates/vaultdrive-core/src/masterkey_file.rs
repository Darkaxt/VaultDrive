//! `masterkey.cryptomator` (`common/MasterkeyFile.java`, `common/MasterkeyFileAccess.java`).
use crate::crypto::kdf::{check_scrypt_params, scrypt_kek};
use crate::crypto::keywrap::{unwrap_key, wrap_key};
use crate::crypto::masterkey::Masterkey;
use crate::crypto::rng::Rng;
use crate::error::{CoreError, Result};
use crate::storage::Storage;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const DEFAULT_MASTERKEY_FILE_VERSION: u32 = 999;
pub const DEFAULT_SCRYPT_SALT_LENGTH: usize = 8;
pub const DEFAULT_SCRYPT_COST_PARAM: u32 = 1 << 15;
pub const DEFAULT_SCRYPT_BLOCK_SIZE: u32 = 8;

mod base64_bytes {
    use data_encoding::BASE64;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        BASE64.encode(bytes).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        BASE64
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// JSON schema of the masterkey file. Field order matches Gson's output so re-serialization is byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterkeyFile {
    pub version: u32,
    #[serde(rename = "scryptSalt", with = "base64_bytes")]
    pub scrypt_salt: Vec<u8>,
    #[serde(rename = "scryptCostParam")]
    pub scrypt_cost_param: u32,
    #[serde(rename = "scryptBlockSize")]
    pub scrypt_block_size: u32,
    #[serde(rename = "primaryMasterKey", with = "base64_bytes")]
    pub primary_master_key: Vec<u8>,
    #[serde(rename = "hmacMasterKey", with = "base64_bytes")]
    pub hmac_master_key: Vec<u8>,
    #[serde(rename = "versionMac", with = "base64_bytes")]
    pub version_mac: Vec<u8>,
}

impl MasterkeyFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| CoreError::InvalidMasterkeyFile(format!("unreadable JSON: {e}")))
    }

    /// Pretty-printed JSON, identical to Gson's `setPrettyPrinting()` output (2-space indent, no trailing newline).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("MasterkeyFile serializes")
    }

    /// What [`is_valid`](Self::is_valid) checks, with a message saying what is wrong. Called by
    /// [`MasterkeyFileAccess::load_bytes`] before any key derivation, so an absurd
    /// `scryptCostParam` costs nothing but a parse.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            return Err(CoreError::InvalidMasterkeyFile("version is 0".into()));
        }
        if self.primary_master_key.is_empty()
            || self.hmac_master_key.is_empty()
            || self.version_mac.is_empty()
        {
            return Err(CoreError::InvalidMasterkeyFile(
                "a wrapped key or the version MAC is missing".into(),
            ));
        }
        // The scrypt parameters decide how much memory unlocking this file costs, and the file may
        // come from anywhere. See `crypto::kdf::check_scrypt_params`.
        check_scrypt_params(self.scrypt_cost_param, self.scrypt_block_size)
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

#[derive(Clone)]
pub struct MasterkeyFileAccess {
    pepper: Vec<u8>,
}

/// The pepper is secret; never print it.
impl std::fmt::Debug for MasterkeyFileAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterkeyFileAccess { pepper: <redacted> }")
    }
}

/// Writes `<path>.tmp` and renames it over `path`, so there is a complete masterkey file at every
/// moment.
pub(crate) fn replace_masterkey_file(storage: &Storage, path: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        CoreError::InvalidArgument(format!("not a file path: {}", path.display()))
    })?;
    let tmp_path = path.with_file_name(format!("{file_name}.tmp"));
    // An interrupted run leaves its `.tmp` behind. `path` was not touched then, so the leftover is of
    // no use to anybody.
    let cleared = match storage.remove_file(&tmp_path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    cleared
        .and_then(|()| storage.write_new_synced(&tmp_path, bytes))
        .map_err(|e| {
            CoreError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "cannot create temporary masterkey file {}: {e}",
                    tmp_path.display()
                ),
            ))
        })?;
    // Not a plain `rename`: the contents are on the platter by now, but the directory entry that names
    // them is not until the directory itself is synced. A directory sync that fails *after* the rename
    // leaves the key file where it belongs and only the promise that its name survives a power cut
    // unkept: a warning, not a failure.
    crate::durability::rename_durably(storage, &tmp_path, path)?.warn_unconfirmed(path.display());
    Ok(())
}

/// NFC never needs more than three times the bytes, so the string does not grow and leaves no copy
/// of the passphrase behind.
fn nfc(passphrase: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(passphrase.len() * 3));
    out.extend(passphrase.nfc());
    out
}

impl MasterkeyFileAccess {
    pub fn new(pepper: Vec<u8>) -> Self {
        Self { pepper }
    }

    pub fn read_alleged_vault_version(bytes: &[u8]) -> Result<u32> {
        Ok(MasterkeyFile::parse(bytes)?.version)
    }

    pub fn load(&self, storage: &Storage, path: &Path, passphrase: &str) -> Result<Masterkey> {
        let bytes = storage.read(path)?;
        self.load_bytes(&bytes, passphrase)
    }

    pub fn load_bytes(&self, bytes: &[u8], passphrase: &str) -> Result<Masterkey> {
        let file = MasterkeyFile::parse(bytes)?;
        file.validate()?;
        self.unlock(&file, passphrase)
    }

    /// Note that `versionMac` is not checked here: cryptolib 2.x writes it for compatibility with
    /// pre-format-8 readers only and moved integrity protection of the vault version to the signed
    /// vault config, so an unlock succeeds regardless of the stored MAC.
    ///
    /// The passphrase counts in its NFC form, as in Cryptomator's apps, so it does not matter how a
    /// keyboard composes accents. A file locked by a program that does not normalise opens with the
    /// passphrase exactly as given.
    pub fn unlock(&self, file: &MasterkeyFile, passphrase: &str) -> Result<Masterkey> {
        let normalized = nfc(passphrase);
        match self.unlock_exact(file, &normalized) {
            Err(CoreError::InvalidPassphrase) if normalized.as_str() != passphrase => {
                self.unlock_exact(file, passphrase)
            }
            result => result,
        }
    }

    fn unlock_exact(&self, file: &MasterkeyFile, passphrase: &str) -> Result<Masterkey> {
        let kek = scrypt_kek(
            passphrase,
            &file.scrypt_salt,
            &self.pepper,
            file.scrypt_cost_param,
            file.scrypt_block_size,
        )?;
        let enc_key =
            unwrap_key(&kek, &file.primary_master_key).map_err(|_| CoreError::InvalidPassphrase)?;
        let mac_key =
            unwrap_key(&kek, &file.hmac_master_key).map_err(|_| CoreError::InvalidPassphrase)?;
        Ok(Masterkey::from_parts(&enc_key, &mac_key))
    }

    /// Writes `versionMac` (HMAC-SHA256 of the big-endian vault version under the MAC key) purely for
    /// legacy compatibility; it is not verified on [`unlock`](Self::unlock) (cryptolib 2.x behaviour —
    /// integrity of the version moved to the signed vault config).
    pub fn lock(
        &self,
        masterkey: &Masterkey,
        passphrase: &str,
        vault_version: u32,
        cost_param: u32,
        rng: &mut dyn Rng,
    ) -> Result<MasterkeyFile> {
        let mut salt = vec![0u8; DEFAULT_SCRYPT_SALT_LENGTH];
        rng.fill(&mut salt);
        let kek = scrypt_kek(
            &nfc(passphrase),
            &salt,
            &self.pepper,
            cost_param,
            DEFAULT_SCRYPT_BLOCK_SIZE,
        )?;
        let mut mac = Hmac::<Sha256>::new_from_slice(masterkey.mac_key())
            .expect("HMAC accepts any key length");
        mac.update(&vault_version.to_be_bytes());
        let version_mac = mac.finalize().into_bytes().to_vec();
        Ok(MasterkeyFile {
            version: vault_version,
            scrypt_salt: salt,
            scrypt_cost_param: cost_param,
            scrypt_block_size: DEFAULT_SCRYPT_BLOCK_SIZE,
            primary_master_key: wrap_key(&kek, masterkey.enc_key()).to_vec(),
            hmac_master_key: wrap_key(&kek, masterkey.mac_key()).to_vec(),
            version_mac,
        })
    }

    pub fn persist_bytes(
        &self,
        masterkey: &Masterkey,
        passphrase: &str,
        vault_version: u32,
        cost_param: u32,
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        Ok(self
            .lock(masterkey, passphrase, vault_version, cost_param, rng)?
            .to_json()
            .into_bytes())
    }

    /// Writes the masterkey file in one step, see [`replace_masterkey_file`].
    pub fn persist(
        &self,
        storage: &Storage,
        masterkey: &Masterkey,
        path: &Path,
        passphrase: &str,
        vault_version: u32,
        rng: &mut dyn Rng,
    ) -> Result<()> {
        let bytes = self.persist_bytes(
            masterkey,
            passphrase,
            vault_version,
            DEFAULT_SCRYPT_COST_PARAM,
            rng,
        )?;
        replace_masterkey_file(storage, path, &bytes)
    }

    pub fn change_passphrase(
        &self,
        bytes: &[u8],
        old_passphrase: &str,
        new_passphrase: &str,
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        let original = MasterkeyFile::parse(bytes)?;
        original.validate()?;
        let key = self.unlock(&original, old_passphrase)?;
        let updated = self.lock(
            &key,
            new_passphrase,
            original.version,
            original.scrypt_cost_param,
            rng,
        )?;
        Ok(updated.to_json().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rng::DetRng;

    const PASSPHRASE: &str = "test-password-123";

    /// Written by cryptolib 2.2.2 `MasterkeyFileAccess.persist(masterkey 00..3f, out, "test-password-123", 999, 1024)`
    /// with the deterministic RNG at counter 8 (salt a8..af).
    const JAVA_FILE_N1024: &str = "{\n  \"version\": 999,\n  \"scryptSalt\": \"qKmqq6ytrq8=\",\n  \"scryptCostParam\": 1024,\n  \"scryptBlockSize\": 8,\n  \"primaryMasterKey\": \"LA//cCFKBRjcCgISzMSIjL0Fn2YQATOR/IVnzFFkaOx24s0tLAXCEw==\",\n  \"hmacMasterKey\": \"E1kytsBb50pNsNR2Oh0a/bQFJ7fozm9WK571i2SfVKRw0m/p0cR9Ew==\",\n  \"versionMac\": \"te38NaywQwzDL8JpI/7fH4rBjoqfEz4JpdlYujCZlz8=\"\n}";

    /// Same masterkey and passphrase, default cost 32768, RNG at counter 0 (salt a0..a7).
    const JAVA_FILE_DEFAULT: &str = "{\n  \"version\": 999,\n  \"scryptSalt\": \"oKGio6Slpqc=\",\n  \"scryptCostParam\": 32768,\n  \"scryptBlockSize\": 8,\n  \"primaryMasterKey\": \"HF3Q2cbpzZVISNl7oZ7XSwt3RAIcWNXco3Vs4LEJFqC1m0153R2tAQ==\",\n  \"hmacMasterKey\": \"kWEWMRWW1WZb43j0RF5AYFN9G43uDEo8Pq8xYmv8W3eU9x0SBpnu7A==\",\n  \"versionMac\": \"te38NaywQwzDL8JpI/7fH4rBjoqfEz4JpdlYujCZlz8=\"\n}";

    fn sequential_key() -> Masterkey {
        let mut raw = [0u8; 64];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        Masterkey::from_raw(raw)
    }

    #[test]
    fn parses_java_file() {
        let file = MasterkeyFile::parse(JAVA_FILE_N1024.as_bytes()).unwrap();
        assert_eq!(file.version, 999);
        assert_eq!(
            file.scrypt_salt,
            vec![0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf]
        );
        assert_eq!(file.scrypt_cost_param, 1024);
        assert_eq!(file.scrypt_block_size, 8);
        assert_eq!(file.primary_master_key.len(), 40);
        assert!(file.is_valid());
    }

    #[test]
    fn unlocks_java_file_with_correct_passphrase() {
        let access = MasterkeyFileAccess::new(Vec::new());
        let key = access
            .load_bytes(JAVA_FILE_N1024.as_bytes(), PASSPHRASE)
            .unwrap();
        assert_eq!(key.raw(), sequential_key().raw());
    }

    #[test]
    fn wrong_passphrase_is_reported_as_invalid_passphrase() {
        let access = MasterkeyFileAccess::new(Vec::new());
        assert!(matches!(
            access.load_bytes(JAVA_FILE_N1024.as_bytes(), "wrong"),
            Err(CoreError::InvalidPassphrase)
        ));
    }

    #[test]
    fn persist_bytes_is_byte_identical_to_java_output() {
        let access = MasterkeyFileAccess::new(Vec::new());
        let bytes = access
            .persist_bytes(
                &sequential_key(),
                PASSPHRASE,
                999,
                1024,
                &mut DetRng::starting_at(8),
            )
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), JAVA_FILE_N1024);
    }

    #[test]
    fn persist_with_default_cost_matches_java() {
        let access = MasterkeyFileAccess::new(Vec::new());
        let bytes = access
            .persist_bytes(
                &sequential_key(),
                PASSPHRASE,
                DEFAULT_MASTERKEY_FILE_VERSION,
                DEFAULT_SCRYPT_COST_PARAM,
                &mut DetRng::default(),
            )
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), JAVA_FILE_DEFAULT);
    }

    #[test]
    fn a_passphrase_works_however_its_accents_are_composed() {
        let access = MasterkeyFileAccess::new(Vec::new());
        let (composed, decomposed) = ("contrase\u{f1}a", "contrasen\u{303}a");
        for (lock, unlock) in [(composed, decomposed), (decomposed, composed)] {
            let file = access
                .lock(&sequential_key(), lock, 999, 1024, &mut DetRng::default())
                .unwrap();
            assert_eq!(
                access.unlock(&file, unlock).unwrap().raw(),
                sequential_key().raw()
            );
            // the form Cryptomator's apps use
            access.unlock_exact(&file, composed).unwrap();
        }
        // locked by a program that does not normalise
        let salt = [7u8; 8];
        let kek = scrypt_kek(decomposed, &salt, b"", 1024, 8).unwrap();
        let mut file = MasterkeyFile::parse(JAVA_FILE_N1024.as_bytes()).unwrap();
        file.scrypt_salt = salt.to_vec();
        file.primary_master_key = wrap_key(&kek, sequential_key().enc_key()).to_vec();
        file.hmac_master_key = wrap_key(&kek, sequential_key().mac_key()).to_vec();
        assert_eq!(
            access.unlock(&file, decomposed).unwrap().raw(),
            sequential_key().raw()
        );
        assert!(matches!(
            access.unlock(&file, "contrasena"),
            Err(CoreError::InvalidPassphrase)
        ));
    }

    #[test]
    fn debug_does_not_print_the_pepper() {
        let rendered = format!("{:?}", MasterkeyFileAccess::new(b"s3cr3t-pepper".to_vec()));
        assert_eq!(rendered, "MasterkeyFileAccess { pepper: <redacted> }");
        assert!(!rendered.contains("s3cr3t"));
    }

    #[test]
    fn read_alleged_vault_version_reads_version_field() {
        assert_eq!(
            MasterkeyFileAccess::read_alleged_vault_version(JAVA_FILE_N1024.as_bytes()).unwrap(),
            999
        );
    }

    #[test]
    fn invalid_json_is_invalid_masterkey_file() {
        assert!(matches!(
            MasterkeyFile::parse(b"{\"version\": 7}"),
            Err(CoreError::InvalidMasterkeyFile(_))
        ));
        assert!(matches!(
            MasterkeyFile::parse(b"not json"),
            Err(CoreError::InvalidMasterkeyFile(_))
        ));
    }

    #[test]
    fn change_passphrase_keeps_key_version_and_cost() {
        let access = MasterkeyFileAccess::new(Vec::new());
        let changed = access
            .change_passphrase(
                JAVA_FILE_N1024.as_bytes(),
                PASSPHRASE,
                "new-pass",
                &mut DetRng::default(),
            )
            .unwrap();
        let file = MasterkeyFile::parse(&changed).unwrap();
        assert_eq!(file.scrypt_cost_param, 1024);
        assert_eq!(file.version, 999);
        assert_eq!(
            access.load_bytes(&changed, "new-pass").unwrap().raw(),
            sequential_key().raw()
        );
        assert!(matches!(
            access.load_bytes(&changed, PASSPHRASE),
            Err(CoreError::InvalidPassphrase)
        ));
    }

    #[test]
    fn persist_writes_via_tmp_file_and_replaces_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("masterkey.cryptomator");
        std::fs::write(&path, b"old").unwrap();
        // left behind by an interrupted run
        std::fs::write(dir.path().join("masterkey.cryptomator.tmp"), b"half").unwrap();
        let access = MasterkeyFileAccess::new(Vec::new());
        access
            .persist(
                &Storage::local(),
                &sequential_key(),
                &path,
                PASSPHRASE,
                999,
                &mut DetRng::default(),
            )
            .unwrap();
        assert!(!dir.path().join("masterkey.cryptomator.tmp").exists());
        let key = access.load(&Storage::local(), &path, PASSPHRASE).unwrap();
        assert_eq!(key.raw(), sequential_key().raw());
    }

    /// The file-level check runs before any key derivation, so the error names the file rather
    /// than an "invalid argument", and the exit code is 1 (a broken file) rather than 2 (usage).
    #[test]
    fn a_masterkey_file_with_an_absurd_cost_parameter_is_refused_when_it_is_read() {
        let hostile = JAVA_FILE_DEFAULT.replace(
            "\"scryptCostParam\": 32768",
            "\"scryptCostParam\": 16777216",
        );
        let err = MasterkeyFileAccess::new(Vec::new())
            .load_bytes(hostile.as_bytes(), PASSPHRASE)
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidMasterkeyFile(_)),
            "wrong error type: {err:?}"
        );
        assert!(
            err.to_string().contains("16777216"),
            "the value is not in the message: {err}"
        );
    }

    /// `is_valid` keeps its meaning: it is `validate().is_ok()`, so every caller that only wants a
    /// boolean is unaffected.
    #[test]
    fn is_valid_agrees_with_validate() {
        let good = MasterkeyFile::parse(JAVA_FILE_DEFAULT.as_bytes()).unwrap();
        assert!(good.is_valid() && good.validate().is_ok());
        for bad in [
            MasterkeyFile {
                scrypt_cost_param: 1 << 24,
                ..good.clone()
            },
            MasterkeyFile {
                scrypt_block_size: 128,
                ..good.clone()
            },
            MasterkeyFile {
                version: 0,
                ..good.clone()
            },
            MasterkeyFile {
                version_mac: Vec::new(),
                ..good.clone()
            },
        ] {
            assert!(!bad.is_valid() && bad.validate().is_err(), "{bad:?}");
        }
    }

    /// The fixtures and the Java-written reference files must still load: this is a limit on
    /// absurdity, not a change to the format.
    #[test]
    fn the_java_reference_files_still_load() {
        for text in [JAVA_FILE_N1024, JAVA_FILE_DEFAULT] {
            let file = MasterkeyFile::parse(text.as_bytes()).unwrap();
            file.validate()
                .expect("a Java-written masterkey file is inside the limits");
        }
    }
}
