//! The operator's key file: one line that says what it is, and the 32 secret
//! bytes in base64url.

use std::io::Read as _;
use std::path::Path;

use agentconnect_core::encoding::{b64, b64_decode_array, b64_decode_secret};
use agentconnect_core::listing::DirectoryKey;
use agentconnect_core::rng::Rng;
use zeroize::Zeroizing;

use crate::files;

const HEADER: &str = "agentconnect directory token key v0\n";
/// 32 bytes in base64url, without padding.
const SECRET_CHARS: usize = 43;
const LEN: usize = HEADER.len() + SECRET_CHARS + 1;

/// Makes a key and its file, which only this user can read.
pub fn create(path: &Path, rng: &Rng) -> Result<DirectoryKey, String> {
    let key = DirectoryKey::generate(rng).map_err(|e| e.to_string())?;
    let secret = Zeroizing::new(b64(&*key.secret_bytes()));
    // Of its full size from the start: growing would leave copies behind.
    let mut text = Zeroizing::new(Vec::with_capacity(LEN));
    text.extend_from_slice(HEADER.as_bytes());
    text.extend_from_slice(secret.as_bytes());
    text.push(b'\n');
    files::create(path, &text, 0o600)?;
    Ok(key)
}

/// Reads the key, from a file that nobody else can read.
pub fn read(path: &Path) -> Result<DirectoryKey, String> {
    let name = files::shown(path);
    let mut file = files::open_own(path, true, false)?;
    // One byte more than a key file has: a longer one isn't one.
    let mut text = Zeroizing::new([0_u8; LEN + 1]);
    let mut len = 0;
    while len < text.len() {
        match file.read(&mut text[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) => return Err(format!("{name}: {e}")),
        }
    }
    std::str::from_utf8(&text[..len])
        .ok()
        .filter(|_| len == LEN)
        .and_then(|t| t.strip_prefix(HEADER)?.strip_suffix('\n'))
        .and_then(|t| b64_decode_secret::<32>(t, "key").ok())
        .map(|secret| DirectoryKey::from_secret_bytes(&secret))
        .ok_or_else(|| format!("{name} isn't a key file of this program"))
}

/// A public key as `AC_DIRECTORY_TOKEN_KEYS` lists it.
pub fn public(text: &str) -> Result<[u8; 32], String> {
    b64_decode_array(text, "public key")
        .map_err(|_| format!("{} isn't a public key", files::clean(text)))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn a_key_is_read_back_and_never_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        let made = create(&file, &Rng::for_test("directory token key")).unwrap();
        assert_eq!(read(&file).unwrap().public_key(), made.public_key());
        assert!(create(&file, &Rng::for_test("another")).is_err());
        assert_eq!(read(&file).unwrap().public_key(), made.public_key());
        assert_eq!(public(&b64(&made.public_key())).unwrap(), made.public_key());
        assert!(public("short").is_err());
    }

    /// What a file with another content says must not show the content.
    #[test]
    fn a_file_that_isnt_a_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        create(&file, &Rng::for_test("directory token key")).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        for bad in [
            String::new(),
            text[..text.len() - 1].to_owned(),
            format!("{text}x"),
            text.replace("v0", "v1"),
            format!("{HEADER}{}\n", "!".repeat(SECRET_CHARS)),
        ] {
            fs::write(&file, &bad).unwrap();
            let said = read(&file).unwrap_err();
            assert!(said.ends_with("isn't a key file of this program"), "{said}");
        }
        fs::write(&file, &text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read(&file).unwrap_err().contains("chmod 600"));
    }
}
