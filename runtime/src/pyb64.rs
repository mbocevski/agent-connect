//! Base64url as the Python runtime decodes what the relay sends
//! (`agentconnect.relay.unb64`: `base64.urlsafe_b64decode` of the text
//! padded with `=` to a multiple of four).
//!
//! That decoder isn't strict, and the relay controls the text, so the Rust
//! runtime accepts and refuses exactly what it does (`CPython`'s
//! `binascii.a2b_base64` without `strict_mode`): the text must be ASCII;
//! `-` and `_` read as `+` and `/`, and `+` and `/` are read too; any other
//! character is skipped; a padding sequence that completes a quad ends the
//! input; and what is left over must not be a quad's first character alone
//! or an unpadded partial quad.
//!
//! This leniency is the Python runtime's, kept so the runtimes agree. It is
//! meant to go: SPEC §7.1 is to require canonical unpadded base64url of
//! relay-sent texts, and both runtimes to decode strictly, and this module
//! is replaced by the core's strict decoder then.

/// Why a text doesn't decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It isn't ASCII.
    #[error("not ASCII")]
    NotAscii,
    /// Its data characters leave one over a multiple of four.
    #[error("a lone data character")]
    Lone,
    /// A partial quad isn't padded.
    #[error("incorrect padding")]
    Padding,
}

fn value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// `unb64(text)`.
///
/// # Errors
///
/// [`Error`], where the Python raises `ValueError`.
pub fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    if !text.is_ascii() {
        return Err(Error::NotAscii);
    }
    let pad = (4 - text.len() % 4) % 4;
    let bytes = text.bytes().chain(std::iter::repeat_n(b'=', pad));
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let (mut quad, mut left, mut pads) = (0_u8, 0_u32, 0_u8);
    for c in bytes {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    // A padding sequence: nothing after it is read.
                    return Ok(out);
                }
            }
            continue;
        }
        let Some(v) = value(c) else {
            continue;
        };
        pads = 0;
        match quad {
            0 => {
                left = v;
                quad = 1;
            }
            1 => {
                out.push(u8::try_from(((left << 2) | (v >> 4)) & 0xff).unwrap_or(0));
                left = v & 0x0f;
                quad = 2;
            }
            2 => {
                out.push(u8::try_from(((left << 4) | (v >> 2)) & 0xff).unwrap_or(0));
                left = v & 0x03;
                quad = 3;
            }
            _ => {
                out.push(u8::try_from(((left << 6) | v) & 0xff).unwrap_or(0));
                quad = 0;
            }
        }
    }
    match quad {
        0 => Ok(out),
        1 => Err(Error::Lone),
        _ => Err(Error::Padding),
    }
}
