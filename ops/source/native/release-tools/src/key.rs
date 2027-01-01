//! The approval key: its file, which holds the base64 32-byte Ed25519 seed, and a new one. A seed is
//! wiped from memory as soon as the key is made from it, and the key when it is dropped.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write};
use std::os::unix::fs::OpenOptionsExt as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::Stop;
use crate::flags;

const SEED_BYTES: usize = 32;
/// A base64 seed and a line break.
const SEED_FILE_BYTES: usize = 45;
/// The most a key file may hold: a base64 seed is 44 characters.
const MAX_KEY_FILE_BYTES: usize = 1024;

/// Makes a key, writes its seed to a file that must not exist, and prints the public key.
pub fn keygen(args: &[String], stdout: &mut impl Write) -> Result<(), Stop> {
    let given = flags::parse(
        "keygen",
        &[flags::text(
            "out",
            "private key file to create (must not exist)",
        )],
        args,
    )?;
    let out = given.text("out");
    if out.is_empty() {
        return Err(Stop::Failed("-out is required".to_owned()));
    }
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    getrandom::fill(seed.as_mut_slice()).map_err(|error| error.to_string())?;
    let failed = |error: std::io::Error| format!("open {out}: {error}");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(failed)?;
    // Sized once: a string that grew would leave a copy of the seed behind.
    let mut line = Zeroizing::new([b'\n'; SEED_FILE_BYTES]);
    STANDARD
        .encode_slice(seed.as_slice(), line.as_mut_slice())
        .map_err(|error| error.to_string())?;
    file.write_all(line.as_slice()).map_err(failed)?;
    let public = SigningKey::from_bytes(&seed).verifying_key();
    writeln!(stdout, "{}", STANDARD.encode(public.as_bytes()))
        .map_err(|error| Stop::Failed(error.to_string()))
}

/// The key whose seed the file at `path` holds.
pub fn read(path: &str) -> Result<SigningKey, String> {
    let failed = |error: std::io::Error| format!("open {path}: {error}");
    let mut file = File::open(path).map_err(failed)?;
    // One buffer that never grows, so no copy of the seed is left behind.
    let mut text = Zeroizing::new([0; MAX_KEY_FILE_BYTES]);
    let mut length = 0_usize;
    while let Some(free) = text.get_mut(length..).filter(|free| !free.is_empty()) {
        let read = file.read(free).map_err(failed)?;
        if read == 0 {
            break;
        }
        length = length.saturating_add(read);
    }
    text.get(..length)
        .filter(|text| text.len() < MAX_KEY_FILE_BYTES)
        .and_then(seed)
        .map(|seed| SigningKey::from_bytes(&seed))
        .ok_or_else(|| "key file must hold a base64 32-byte Ed25519 seed".to_owned())
}

/// The seed in `text`: strict base64, with space around it and line breaks within it ignored.
fn seed(text: &[u8]) -> Option<Zeroizing<[u8; SEED_BYTES]>> {
    let mut packed = Zeroizing::new([0; MAX_KEY_FILE_BYTES]);
    let mut length = 0_usize;
    for byte in text.trim_ascii() {
        if !matches!(byte, b'\r' | b'\n') {
            *packed.get_mut(length)? = *byte;
            length = length.saturating_add(1);
        }
    }
    let mut decoded = Zeroizing::new([0; MAX_KEY_FILE_BYTES]);
    let written = STANDARD
        .decode_slice(packed.get(..length)?, decoded.as_mut_slice())
        .ok()?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    let decoded = decoded.get(..written)?;
    (decoded.len() == SEED_BYTES).then(|| seed.copy_from_slice(decoded))?;
    Some(seed)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::test_support::Folder;

    fn keygen_to(path: &str) -> Result<String, Stop> {
        let mut stdout = Vec::new();
        keygen(&["-out".to_owned(), path.to_owned()], &mut stdout)?;
        Ok(String::from_utf8(stdout).unwrap())
    }

    #[test]
    fn a_new_key_is_private_and_reads_back() {
        let folder = Folder::new();
        let path = folder.path("key");
        let public = keygen_to(&path).unwrap();
        let key = read(&path).unwrap();
        assert_eq!(
            public,
            STANDARD.encode(key.verifying_key().as_bytes()) + "\n"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap().len(), 45);
        assert_ne!(keygen_to(&folder.path("other")).unwrap(), public);
    }

    #[test]
    fn an_existing_file_is_never_replaced() {
        let folder = Folder::new();
        let path = folder.file("key", "kept");
        assert!(matches!(keygen_to(&path), Err(Stop::Failed(_))));
        assert_eq!(std::fs::read(&path).unwrap(), b"kept");
        assert_eq!(
            keygen(&[], &mut Vec::new()),
            Err(Stop::Failed("-out is required".to_owned()))
        );
    }

    #[test]
    fn only_a_base64_seed_reads_as_a_key() {
        let folder = Folder::new();
        let seed = STANDARD.encode([7; 32]);
        let expected = SigningKey::from_bytes(&[7; 32]);
        for text in [
            seed.clone(),
            format!("{seed}\n"),
            format!(" \t{seed}\r\n\n"),
            format!("{}\r\n{}", &seed[..20], &seed[20..]),
        ] {
            let key = read(&folder.file("key", &text)).unwrap();
            assert_eq!(key.as_bytes(), expected.as_bytes(), "{text:?}");
        }
        for text in [
            String::new(),
            "\n".to_owned(),
            "not base64".to_owned(),
            seed.trim_end_matches('=').to_owned(),
            STANDARD.encode([7; 31]),
            STANDARD.encode([7; 33]),
            STANDARD.encode([7; 64]),
            // The last character carries bits a strict reader refuses.
            format!("{}d=", &seed[..42]),
            format!("{seed}{seed}"),
            format!("{seed}{}", " ".repeat(MAX_KEY_FILE_BYTES)),
        ] {
            let error = read(&folder.file("key", &text)).unwrap_err();
            assert_eq!(error, "key file must hold a base64 32-byte Ed25519 seed");
        }
        assert!(read(&folder.path("missing")).unwrap_err().contains("open"));
    }
}
