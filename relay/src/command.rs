//! The operator's commands: block and unblock a mailbox or an address
//! prefix, list the blocks, and close an invite or a door. They write to the
//! relay's database and end; a running relay takes a change in within about
//! a second.

use std::fmt::Write as _;

use crate::blocks::{Block, Refused, Target, may_block};
use crate::quota::Cidr;
use crate::restart::existing_database;
use crate::sqlite::SqliteStore;

/// The commands' usage, one per line.
pub const USAGE: &str = "\
block mailbox <id> [--for <time>] [--note <text>]
block address <prefix> [--for <time>] [--note <text>] [--force]
unblock mailbox <id>
unblock address <prefix>
blocks
close-invite <id>
close-door <id>";

/// Longest note kept with a block, in characters.
const NOTE_MAX: usize = 200;

/// A command, read from its arguments.
#[derive(Debug, PartialEq)]
enum Command {
    Block(Block, bool),
    Unblock(String, String),
    List,
    CloseInvite(String),
    CloseDoor(String),
}

/// Seconds of `30m`, `12h` or `7d`.
fn seconds(text: &str) -> Result<u64, String> {
    let unit = match text.chars().last() {
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => 0,
    };
    let count = text.get(..text.len().saturating_sub(1)).unwrap_or("");
    count
        .parse::<u64>()
        .ok()
        .filter(|_| count.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.checked_mul(unit))
        .filter(|secs| *secs > 0)
        .ok_or_else(|| format!("not a time such as 30m, 12h or 7d: {text}"))
}

/// Read a command; `None` if the arguments aren't one of [`USAGE`].
fn parse(args: &[&str], now: u64) -> Option<Result<Command, String>> {
    Some(match args {
        ["blocks"] => Ok(Command::List),
        ["close-invite", id] => Ok(Command::CloseInvite((*id).to_owned())),
        ["close-door", id] => Ok(Command::CloseDoor((*id).to_owned())),
        ["unblock", kind @ ("mailbox" | "address"), value] => {
            Ok(Command::Unblock((*kind).to_owned(), (*value).to_owned()))
        }
        ["block", kind @ ("mailbox" | "address"), value, options @ ..] => {
            let (mut until, mut note, mut force) = (None, None, false);
            let mut rest = options;
            loop {
                rest = match rest {
                    [] => break,
                    ["--for", time, rest @ ..] if until.is_none() => {
                        match seconds(time) {
                            Ok(secs) => until = Some(now.saturating_add(secs)),
                            Err(e) => return Some(Err(e)),
                        }
                        rest
                    }
                    ["--note", text, rest @ ..] if note.is_none() => {
                        let short = text.chars().count() <= NOTE_MAX;
                        if !short || text.chars().any(char::is_control) {
                            let e = format!("a note is one line of at most {NOTE_MAX} characters");
                            return Some(Err(e));
                        }
                        note = Some((*text).to_owned());
                        rest
                    }
                    ["--force", rest @ ..] if *kind == "address" => {
                        force = true;
                        rest
                    }
                    _ => return None,
                };
            }
            let block = |target| Block {
                target,
                until,
                note,
            };
            Target::parse(kind, value).map(|t| Command::Block(block(t), force))
        }
        _ => return None,
    })
}

/// How long a block lasts, in words.
fn lasting(until: Option<u64>, now: u64) -> String {
    let Some(left) = until.map(|until| until.saturating_sub(now)) else {
        return "for good".into();
    };
    let (n, unit) = match left {
        0..7200 => (left.div_ceil(60), "min"),
        7200..172_800 => (left.div_ceil(3600), "h"),
        _ => (left.div_ceil(86400), "days"),
    };
    format!("for {n} {unit}")
}

/// Run a command on the database `db` names; `trusted` are the configured
/// proxies. `None` if the arguments aren't one of [`USAGE`], else what to
/// print, or why it failed.
pub async fn run(
    args: &[&str],
    db: &str,
    trusted: &[Cidr],
    now: u64,
) -> Option<Result<String, String>> {
    Some(match parse(args, now)? {
        Ok(command) => apply(command, db, trusted, now).await,
        Err(e) => Err(e),
    })
}

async fn apply(command: Command, db: &str, trusted: &[Cidr], now: u64) -> Result<String, String> {
    if let Command::Block(block, force) = &command
        && let Target::Address(prefix) = &block.target
    {
        may_block(prefix, trusted, *force).map_err(|why| match why {
            Refused::Wide => format!("{prefix} is wide: add --force to block all of it"),
            Refused::TrustedProxy => format!(
                "{prefix} covers a trusted proxy (AC_RELAY_TRUSTED_PROXIES), and so \
                 everyone who comes through it"
            ),
        })?;
    }
    // Opening would create one, and the relay would never look at it.
    if !existing_database(db) {
        return Err(format!("no database at {db}"));
    }
    let store = SqliteStore::open(db).await.map_err(|e| e.to_string())?;
    let failed = |e: crate::store::StoreError| e.to_string();
    match command {
        Command::Block(block, _) => {
            store.block(&block, now).await.map_err(failed)?;
            let (kind, value) = (block.target.kind(), block.target.value());
            Ok(format!(
                "blocked {kind} {value} {}",
                lasting(block.until, now)
            ))
        }
        Command::Unblock(kind, value) => {
            let target = Target::parse(&kind, &value)?;
            let value = target.value();
            if store.unblock(&target).await.map_err(failed)? {
                Ok(format!("unblocked {kind} {value}"))
            } else {
                Err(format!("{kind} {value} isn't blocked"))
            }
        }
        Command::List => {
            let blocks = store.list_blocks(now).await.map_err(failed)?;
            if blocks.is_empty() {
                return Ok("nothing is blocked".into());
            }
            let mut out = String::new();
            for b in blocks {
                let (kind, value) = (b.target.kind(), b.target.value());
                let _ = write!(out, "{kind} {value} {}", lasting(b.until, now));
                if let Some(note) = b.note {
                    let _ = write!(out, ": {note}");
                }
                out.push('\n');
            }
            Ok(out.trim_end().to_owned())
        }
        // The mailbox is what `block mailbox` takes, and nothing else shows it.
        Command::CloseInvite(id) => {
            let mailbox = store.revoke_any_invite(&id).await.map_err(failed)?;
            mailbox
                .map(|mailbox| format!("closed invite {id}, made by mailbox {mailbox}"))
                .ok_or_else(|| format!("the relay has no invite {id}"))
        }
        Command::CloseDoor(id) => {
            let mailbox = store.close_any_door(&id).await.map_err(failed)?;
            mailbox
                .map(|mailbox| format!("closed door {id}, made by mailbox {mailbox}"))
                .ok_or_else(|| format!("the relay has no door {id}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_options_are_read_strictly() {
        for (text, secs) in [("30m", 1800), ("12h", 43200), ("7d", 604_800)] {
            assert_eq!(seconds(text), Ok(secs));
        }
        let huge = format!("{}d", u64::MAX);
        for text in ["", "m", "0h", "+3h", "-1d", "1.5h", "10", "1w", "5é", &huge] {
            assert!(seconds(text).is_err(), "{text}");
        }
        let long = "x".repeat(NOTE_MAX + 1);
        for (args, usage) in [
            (vec!["block"], true),
            (vec!["block", "door", "x"], true),
            (vec!["block", "address", "192.0.2.1", "--for"], true),
            (vec!["block", "mailbox", "x", "--force"], true),
            (vec!["blocks", "x"], true),
            (vec!["block", "mailbox", "x"], false),
            (
                vec!["block", "address", "192.0.2.1", "--note", &long],
                false,
            ),
            (
                vec!["block", "address", "192.0.2.1", "--note", "a\nb"],
                false,
            ),
            (vec!["block", "address", "::ffff:192.0.2.1"], false),
        ] {
            match parse(&args, 0) {
                None => assert!(usage, "{args:?}"),
                Some(read) => assert!(!usage && read.is_err(), "{args:?}"),
            }
        }
    }

    #[test]
    fn the_time_left_is_said_in_words() {
        for (until, words) in [
            (None, "for good"),
            (Some(1090), "for 2 min"),
            (Some(1000 + 12 * 3600), "for 12 h"),
            (Some(1000 + 7 * 86400), "for 7 days"),
        ] {
            assert_eq!(lasting(until, 1000), words);
        }
    }
}
