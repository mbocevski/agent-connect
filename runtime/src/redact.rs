//! `Debug` output that keeps content out.
//!
//! A value that holds a message's plaintext, a peer's note, a credential or
//! a join request can end up in a `{:?}`, a `?field` or a failed `unwrap`
//! without anyone meaning it to: a derived `Debug` prints every field. A type
//! that holds such a field gets its `Debug` from [`redacting_debug!`], which
//! lists every field of the struct, each as `shown` or `hidden`. The macro
//! takes the struct apart without `..`, so adding a field to the struct is a
//! compile error until the field is classified: nothing is printed or hidden
//! by default. A hidden field prints as `[redacted]`.

use std::fmt;

/// What a hidden field prints.
pub(crate) struct Hidden;

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A URL as its origin: scheme, host and port only, never userinfo, a
/// path, a query or a fragment, which may hold a password or a token
/// ([`crate::platform::url_origin`]).
pub(crate) struct Origin<'a>(pub(crate) &'a str);

impl fmt::Debug for Origin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&crate::platform::url_origin(self.0), f)
    }
}

/// A `Debug` for a struct that shows its `shown` fields and prints
/// `[redacted]` for its `hidden` ones. Every field is listed in one or the
/// other.
macro_rules! redacting_debug {
    ($ty:ident { shown: [$($shown:ident),* $(,)?], hidden: [$($hidden:ident),+ $(,)?] $(,)? }) => {
        impl ::std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let Self { $($shown,)* $($hidden: _,)+ } = self;
                f.debug_struct(stringify!($ty))
                    $(.field(stringify!($shown), $shown))*
                    $(.field(stringify!($hidden), &$crate::redact::Hidden))+
                    .finish()
            }
        }
    };
    ($ty:ident<$lt:lifetime> { shown: [$($shown:ident),* $(,)?], hidden: [$($hidden:ident),+ $(,)?] $(,)? }) => {
        impl<$lt> ::std::fmt::Debug for $ty<$lt> {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let Self { $($shown,)* $($hidden: _,)+ } = self;
                f.debug_struct(stringify!($ty))
                    $(.field(stringify!($shown), $shown))*
                    $(.field(stringify!($hidden), &$crate::redact::Hidden))+
                    .finish()
            }
        }
    };
}

pub(crate) use redacting_debug;

#[cfg(test)]
mod tests {
    use super::*;

    struct Row {
        id: u32,
        body: String,
    }
    redacting_debug!(Row {
        shown: [id],
        hidden: [body]
    });

    struct Borrowed<'a> {
        id: &'a str,
        note: &'a str,
    }
    redacting_debug!(Borrowed<'a> { shown: [id], hidden: [note] });

    #[test]
    fn a_hidden_field_prints_as_redacted_and_the_others_as_they_are() {
        let row = Row {
            id: 7,
            body: "the secret text".into(),
        };
        let shown = format!("{row:?}");
        assert_eq!(shown, r"Row { id: 7, body: [redacted] }");
        assert_eq!(row.body.len(), 15, "the field is still there");
    }

    #[test]
    fn it_works_on_a_struct_that_borrows() {
        let row = Borrowed {
            id: "g",
            note: "a peer's note",
        };
        assert_eq!(row.note, "a peer's note", "the field is still there");
        assert_eq!(
            format!("{row:?}"),
            r#"Borrowed { id: "g", note: [redacted] }"#
        );
        assert_eq!(format!("{row:#?}").matches("[redacted]").count(), 1);
    }

    #[test]
    fn hidden_prints_the_same_in_every_format() {
        assert_eq!(format!("{Hidden:?}"), "[redacted]");
        assert_eq!(format!("{Hidden:#?}"), "[redacted]");
    }
}

#[cfg(test)]
mod peer_text;
