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

/// Unpadded base64url length of a 32-byte identity key without `ac:v0:`.
pub const IDENTITY_BODY_CHARS: usize = 43;

fn becomes_space(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Control | GeneralCategory::Format
    ) || c.general_category_group() == GeneralCategoryGroup::Separator
}

fn is_b64url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

/// Whether `raw` has the form of an identity, fingerprint or short id:
/// NFKC, lower-case, keep letters and digits; `acv0…` or 16 or 32 hex digits,
/// an embedded `ac:v0:`, or 43 base64url characters without the prefix.
#[must_use]
pub fn looks_like_id(raw: &str) -> bool {
    let nfkc: String = raw.nfkc().collect();
    let lower: String = nfkc.chars().flat_map(char::to_lowercase).collect();
    if lower.contains("ac:v0:") {
        return true;
    }
    let mut hex_only = true;
    let mut count = 0usize;
    let mut prefix = [0u8; 4];
    for c in lower.chars().filter(|c| {
        matches!(
            c.general_category_group(),
            GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
        )
    }) {
        if count < 4 {
            prefix[count] = if c.is_ascii() { c as u8 } else { 0 };
        }
        hex_only &= c.is_ascii_hexdigit();
        count += 1;
    }
    if count >= 4 && &prefix == b"acv0" {
        return true;
    }
    if hex_only && (count == SHORT_ID_HEX_DIGITS || count == FINGERPRINT_HEX_DIGITS) {
        return true;
    }
    let bare = nfkc.trim_matches(|c| !is_b64url_char(c));
    bare.len() == IDENTITY_BODY_CHARS && bare.chars().all(is_b64url_char)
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
    if !is_one_line_text(cut, MAX_NAME_CHARS) || looks_like_id(cut) {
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
    fn id_lookalikes_clean_to_none_and_ordinary_names_stay() {
        let short = "cd59-3c15-df4c-cccc";
        let fullwidth: String = short
            .chars()
            .map(|c| {
                if c == '-' {
                    c
                } else {
                    char::from_u32(c as u32 + 0xfee0).unwrap()
                }
            })
            .collect();
        for bad in [
            short.replace('-', "\u{2010}"),
            short.replace('-', ":"),
            short.replace('-', "_"),
            fullwidth,
            "cd\u{1d7dd}\u{1d7e1}-\u{1d7db}c\u{1d7d9}\u{1d7dd}-df\u{1d7dc}c-cccc".to_owned(),
            format!("({short})"),
            format!("\u{3010}{short}\u{3011}"),
            format!("#{short}"),
            format!("AC:V0:{}", "V".repeat(43)),
            format!("ac\u{ff1a}v0\u{ff1a}{}", "V".repeat(43)),
            format!("ac:\u{200b}v0:{}", "V".repeat(43)),
            "V".repeat(43),
            format!("{}123", "A_b-C".repeat(8)),
            "acv0lution".to_owned(),
            "Cafe Babe Dead Beef".to_owned(),
        ] {
            assert_eq!(clean(&bad), None, "{bad}");
        }
        for good in [
            "Ada",
            "Cafe Babe",
            "Mac v0",
            "verified",
            "\u{0441}d59-3c15-df4c-cccc",
        ] {
            assert_eq!(clean(good).as_deref(), Some(good), "{good}");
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
