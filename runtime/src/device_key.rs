//! The device key: an instance's public signing key as text, for a person to
//! carry from one host to another (SPEC §9.4). A replica invite is pinned to
//! one, and the human compares it when a device claims their own identity.
//!
//! An instance id can't do either: a host picks its own, so one with a copy
//! of the identity key can take any id it has seen. It can't sign with a key
//! it doesn't have, and every join request is signed (SPEC §6.1).
//!
//! It is public, and it verifies nobody: that is the short code's part.

use agentconnect_core::encoding::{b64, b64_decode_array};

/// What a device key starts with, so that it isn't taken for an export code,
/// a short code or an instance id, nor one of them for it.
pub const PREFIX: &str = "device:v0:";

/// What to pass where a device key is taken. It never repeats what was
/// passed, which may be a secret pasted by mistake (an export code).
pub const EXPECTED: &str = "instance must be the replica's device key (device:v0: and 43 \
                            characters), which `identity import` and `status` print on its \
                            host. An instance id isn't enough: any copy of the identity key \
                            can use it. If that host prints no device key, update \
                            AgentConnect there first";

/// The device key of the instance that signs with the private half of `key`.
#[must_use]
pub fn device_key(key: &[u8; 32]) -> String {
    format!("{PREFIX}{}", b64(key))
}

/// The public signing key that `text` names, or `None` if it isn't a device
/// key: its prefix, then 32 bytes in their one unpadded base64url spelling.
#[must_use]
pub fn parse(text: &str) -> Option<[u8; 32]> {
    b64_decode_array(text.strip_prefix(PREFIX)?, "device key").ok()
}

/// What a stored replica invite's pin compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    /// The instance's signing key.
    Key([u8; 32]),
    /// The instance's id: an invite that 0.2.1 or earlier made. It keeps
    /// other ids out, but it isn't the human's word for one device.
    Id(String),
}

impl Pin {
    /// The pin stored as `text`.
    #[must_use]
    pub fn stored(text: &str) -> Self {
        parse(text).map_or_else(|| Self::Id(text.to_owned()), Self::Key)
    }

    /// Whether the joiner with `sig_key` and `instance_id` is the one named.
    #[must_use]
    pub fn admits(&self, sig_key: &[u8; 32], instance_id: &str) -> bool {
        match self {
            Self::Key(key) => key == sig_key,
            Self::Id(id) => id == instance_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentconnect_core::Rng;

    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    fn key(label: &str) -> [u8; 32] {
        let mut key = [0; 32];
        Rng::for_test(&format!("device-key/{label}"))
            .fill(&mut key)
            .unwrap();
        key
    }

    #[test]
    fn a_device_key_reads_back_as_its_key() {
        let k = key("a");
        let text = device_key(&k);
        assert_eq!(text.len(), PREFIX.len() + 43);
        assert_eq!(parse(&text), Some(k));
        assert_ne!(device_key(&key("b")), text);
    }

    /// One spelling only: nothing that merely decodes to the same bytes.
    #[test]
    fn anything_else_is_no_device_key() {
        let text = device_key(&key("a"));
        let code = text.strip_prefix(PREFIX).unwrap();
        // The last of 43 characters carries four bits: its other two must be 0.
        let (head, last) = text.split_at(text.len() - 1);
        let at = DIGITS
            .iter()
            .position(|d| *d == last.as_bytes()[0])
            .unwrap();
        let other = char::from(DIGITS[at + 1]);
        for wrong in [
            String::new(),
            PREFIX.to_owned(),
            code.to_owned(),
            "0011223344556677".to_owned(),
            format!("{PREFIX}0011223344556677"),
            format!("{text}="),
            format!("{text} "),
            format!(" {text}"),
            format!("{text}A"),
            head.to_owned(),
            format!("{head}{other}"),
            format!("DEVICE:V0:{code}"),
            format!("device:v1:{code}"),
        ] {
            assert_eq!(parse(&wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn a_pin_by_key_ignores_the_id_and_one_by_id_the_key() {
        let (a, b, id) = (key("a"), key("b"), "0011223344556677");
        let by_key = Pin::stored(&device_key(&a));
        assert_eq!(by_key, Pin::Key(a));
        assert!(by_key.admits(&a, "8899aabbccddeeff"));
        assert!(!by_key.admits(&b, id), "another key under any id");
        let by_id = Pin::stored(id);
        assert_eq!(by_id, Pin::Id(id.to_owned()));
        assert!(by_id.admits(&b, id));
        assert!(!by_id.admits(&b, "8899aabbccddeeff"));
    }

    /// A stored value that is neither names no device at all.
    #[test]
    fn a_damaged_pin_admits_nobody() {
        let text = device_key(&key("a"));
        let cut = Pin::stored(&text[..text.len() - 1]);
        assert!(!cut.admits(&key("a"), "0011223344556677"));
    }
}
