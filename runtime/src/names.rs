//! Cleaning a member's display name (SPEC §10.5).

use agentconnect_core::listing::is_one_line_text;
use unicode_normalization::UnicodeNormalization as _;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory as _};

/// Maximum length of a cleaned member name, in Unicode scalar values.
pub const MAX_NAME_CHARS: usize = 80;

/// Hex digits in a short id (`cd59-3c15-df4c-cccc`).
pub const SHORT_ID_HEX_DIGITS: usize = 16;

/// Hex digits in a full fingerprint (SPEC §2).
pub const FINGERPRINT_HEX_DIGITS: usize = 32;

fn becomes_space(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Control | GeneralCategory::Format
    ) || c.general_category_group() == GeneralCategoryGroup::Separator
}

fn looks_like_hex_id(s: &str) -> bool {
    let mut digits = 0usize;
    for c in s.chars() {
        if matches!(c, ' ' | '-' | '[' | ']') {
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return false;
        }
        digits += 1;
    }
    digits == SHORT_ID_HEX_DIGITS || digits == FINGERPRINT_HEX_DIGITS
}

/// Clean `raw` into a single-line member name of at most [`MAX_NAME_CHARS`]
/// scalar values, or `None` when nothing usable remains or the result has
/// the form of an identity, fingerprint or short id.
#[must_use]
pub fn clean(raw: &str) -> Option<String> {
    let mut spaced = String::with_capacity(raw.len());
    let mut prev_space = true;
    for c in raw.chars() {
        if becomes_space(c) {
            if !prev_space {
                spaced.push(' ');
                prev_space = true;
            }
        } else {
            spaced.push(c);
            prev_space = false;
        }
    }
    let trimmed = spaced.trim_end_matches(' ');
    let cut: String = trimmed.nfc().take(MAX_NAME_CHARS).collect();
    let cut = cut.trim_end_matches(' ');
    if !is_one_line_text(cut, MAX_NAME_CHARS) || cut.contains("ac:v0:") || looks_like_hex_id(cut) {
        return None;
    }
    Some(cut.to_owned())
}

#[cfg(test)]
mod tests {
    use agentconnect_core::identity::Identity;
    use agentconnect_core::join::{JoinRequest, join_request_mac};
    use agentconnect_core::rng::Rng;

    use super::{FINGERPRINT_HEX_DIGITS, MAX_NAME_CHARS, SHORT_ID_HEX_DIGITS, clean};

    #[test]
    fn limits_have_their_exact_bounds() {
        assert_eq!(MAX_NAME_CHARS, 80);
        assert_eq!(SHORT_ID_HEX_DIGITS, 16);
        assert_eq!(FINGERPRINT_HEX_DIGITS, 32);

        for n in [79, 80] {
            let s = "a".repeat(n);
            assert_eq!(clean(&s), Some(s));
        }
        assert_eq!(clean(&"a".repeat(81)), Some("a".repeat(80)));
        assert_eq!(
            clean(&format!("{} b", "a".repeat(79))),
            Some("a".repeat(79))
        );

        for marks in [3, 4] {
            let s = format!("b{}", "\u{0301}".repeat(marks));
            assert!(clean(&s).is_some(), "{marks}");
        }
        assert_eq!(clean(&format!("b{}", "\u{0301}".repeat(5))), None);

        for digits in [15, 17, 31, 33] {
            let s = "a".repeat(digits);
            assert_eq!(clean(&s), Some(s));
        }
        for digits in [16, 32] {
            assert_eq!(clean(&"a".repeat(digits)), None);
        }
    }

    #[test]
    fn real_identity_fingerprint_and_short_id_clean_to_none_while_core_joins_stay_unchanged() {
        let rng = Rng::for_test("names-clean");
        let id = Identity::generate(&rng).unwrap();
        let identity = id.id();
        let fp = id.fingerprint();
        let hex: String = fp.chars().filter(|c| *c != ' ').take(16).collect();
        let short = format!(
            "{}-{}-{}-{}",
            &hex[0..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..16]
        );
        let bracketed = format!("[{short}]");

        for candidate in [&identity, &fp, &short, &bracketed, "   ", ""] {
            assert_eq!(clean(candidate), None, "{candidate}");
        }

        // The core continues to accept the same join requests on the wire.
        let key: [u8; 32] = rng.array().unwrap();
        let invite_id: [u8; 16] = rng.array().unwrap();
        let key_package = rng.array::<16>().unwrap().to_vec();
        for raw_name in ["", "   ", &identity, &short] {
            let mut req = JoinRequest {
                invite_id,
                display_name: raw_name.to_owned(),
                mac: [0; 32],
                key_package: key_package.clone(),
                mailbox_id: "A".repeat(22),
                sig: None,
            };
            req.mac = join_request_mac(&key, &req.mac_input());
            let parsed = JoinRequest::from_json(&req.to_json().unwrap()).unwrap();
            assert_eq!(parsed.mac, req.mac);
            assert_eq!(parsed.display_name, raw_name);
        }
    }
}
