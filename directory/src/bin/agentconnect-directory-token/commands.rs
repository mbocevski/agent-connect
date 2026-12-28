//! What the program does with the key: every signature is shown to the
//! operator first, and made only after they agreed.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use agentconnect_core::encoding::{b64, b64_decode_array};
use agentconnect_core::identity::{fingerprint, parse_identity};
use agentconnect_core::listing::{
    DirectoryKey, ListingToken, MAX_LISTING_BYTES, SignedListing, TOKEN_SKEW_SECS, TokenGrant,
    TrustedDirectory, is_listing_name, is_one_line_text, is_owner_domain,
};
use agentconnect_core::rng::Rng;

use crate::args::{Args, Stop, text};
use crate::files::{self, clean, shown};
use crate::key;
use crate::record::{self, Entry, Record, Source};

const DAY: u64 = 24 * 3600;
const MAX_DAYS: u64 = 90;
const MAX_REASON_CHARS: usize = 200;
const LEAKED: &str = "If you didn't issue this token, your key has leaked: see \"A leaked operator \
                      key\" in the directory's README.";

/// Makes a file of this name, with these bytes, where the operator wants it.
type Out<'a> = dyn FnMut(&str, &[u8]) -> Result<(), String> + 'a;

/// What a run has from its surroundings.
pub struct Ctx<'a> {
    /// Unix seconds.
    pub now: u64,
    pub rng: Rng,
    pub input: &'a mut dyn BufRead,
    pub say: &'a mut dyn Write,
}

impl Ctx<'_> {
    /// Shows `text` and waits for exactly `answer`.
    fn agreed(&mut self, text: &str, answer: &str) -> Result<(), Stop> {
        let mut line = String::new();
        write!(self.say, "{text}\nType \"{answer}\" to go on: ")
            .and_then(|()| self.say.flush())
            .and_then(|()| self.input.read_line(&mut line))
            .map_err(|e| Stop::Refused(e.to_string()))?;
        if line.trim() == answer {
            return Ok(());
        }
        Err(Stop::Refused("nothing was signed".into()))
    }
}

/// Runs the command line `given`; what it answers goes to the standard output.
pub fn run(given: impl Iterator<Item = OsString>, ctx: &mut Ctx<'_>) -> Result<String, Stop> {
    let mut given = text(given)?;
    let verb = |given: &mut Vec<String>| {
        if given.is_empty() {
            String::new()
        } else {
            given.remove(0)
        }
    };
    let first = verb(&mut given);
    match first.as_str() {
        "issue" => {
            let known = [
                "key",
                "record",
                "name",
                "identity",
                "owner-domain",
                "days",
                "out",
                "expect-key",
            ];
            issue(&Args::parse(given, &known)?.alone()?, ctx)
        }
        "revoke" => {
            let known = [
                "key",
                "record",
                "name",
                "listing",
                "token-id",
                "reason",
                "out",
                "expect-key",
            ];
            revoke(&Args::parse(given, &known)?.alone()?, ctx)
        }
        "key" | "record" => {
            let second = verb(&mut given);
            match (first.as_str(), second.as_str()) {
                ("key", "create") => {
                    let made = key::create(Path::new(Args::parse(given, &[])?.one()?), &ctx.rng)?;
                    Ok(b64(&made.public_key()))
                }
                ("key", "show") => {
                    let found = key::read(Path::new(Args::parse(given, &[])?.one()?))?;
                    Ok(b64(&found.public_key()))
                }
                ("record", "create") => {
                    let args =
                        Args::parse(given, &["record", "directory", "public-key"])?.alone()?;
                    let path = Path::new(args.need("record")?);
                    let public = key::public(args.need("public-key")?)?;
                    record::create(path, args.need("directory")?, &public, ctx.now)?;
                    Ok(format!("made {}", shown(path)))
                }
                ("record", "add-key") => {
                    let args = Args::parse(given, &["record", "public-key"])?.alone()?;
                    let public = key::public(args.need("public-key")?)?;
                    Record::open(Path::new(args.need("record")?))?.add_key(&public, ctx.now)?;
                    Ok("new tokens are signed with this key from now on".into())
                }
                ("record", "import") => import(&Args::parse(given, &["record"])?, ctx),
                _ => Err(Stop::Usage(format!("unknown command {first} {second:?}"))),
            }
        }
        _ => Err(Stop::Usage(format!("unknown command {first:?}"))),
    }
}

/// The listing in a file that was downloaded from the directory. Its text is
/// the owner's, and nothing of it is shown: the operator signed its token.
fn listing(path: &str) -> Result<SignedListing, String> {
    let bytes = files::read_some(Path::new(path), MAX_LISTING_BYTES)?;
    SignedListing::from_bytes(&bytes)
        .map_err(|e| format!("{} isn't a listing: {e}", shown(Path::new(path))))
}

fn import(args: &Args, ctx: &mut Ctx<'_>) -> Result<String, Stop> {
    let mut record = Record::open(Path::new(args.need("record")?))?;
    if args.rest.is_empty() {
        return Err(Stop::Usage("no listing is given".into()));
    }
    // All or none: a refused file is noticed.
    let mut tokens: Vec<ListingToken> = Vec::new();
    for path in &args.rest {
        let found = listing(path)?;
        let name = shown(Path::new(path));
        record
            .signed(found.token())
            .map_err(|e| format!("{name}: {e}: nothing was recorded"))?;
        tokens.push(found.token().clone());
    }
    for (n, token) in tokens.iter().enumerate() {
        let (id, grant) = (&token.token_id, &token.grant);
        let known = record.find(id).is_some_and(|e| e.gives);
        let earlier = tokens[..n].iter().map(|t| &t.grant);
        let earlier = earlier.filter(|g| g.name == grant.name);
        let holders = record.holder(&grant.name).into_iter();
        let mut holders = holders.chain(earlier.map(|g| g.identity.as_str()));
        let Some(other) = holders.find(|h| *h != grant.identity && !known) else {
            continue;
        };
        let told = format!(
            "The token of this listing:{}\nThe name is another identity's:\n  identity:     \
             {other}\n  fingerprint:  {}\n{LEAKED}\nIf you issued both, go on: the name is then \
             the one's with the newer token.",
            row(id, grant, ctx.now)?,
            person(other)?,
        );
        ctx.agreed(&told, &grant.name)
            .map_err(|_| Stop::Refused("nothing was recorded".into()))?;
    }
    let mut added = 0;
    for token in &tokens {
        added += usize::from(record.token(token, Source::Imported, ctx.now)?);
    }
    Ok(format!(
        "{added} recorded, {} known already",
        tokens.len() - added
    ))
}

/// The key, if it is the one that `--expect-key` and the record name.
fn signer(args: &Args, record: Option<&Record>, new: bool) -> Result<DirectoryKey, Stop> {
    let found = key::read(Path::new(args.need("key")?))?;
    let public = found.public_key();
    if let Some(expected) = args.get("expect-key")
        && key::public(expected)? != public
    {
        return Err(Stop::Refused(format!(
            "the key file has the key {}, not the one expected: nothing was signed",
            b64(&public)
        )));
    }
    if let Some(record) = record {
        record.accepts(&public, new)?;
    }
    Ok(found)
}

fn out(args: &Args) -> Result<PathBuf, String> {
    let folder = PathBuf::from(args.get("out").unwrap_or("."));
    files::is_folder(&folder)?;
    // It stands in the commands this prints, and shells differ on a backslash.
    let name = folder.to_string_lossy();
    if name.contains('\\') || shown(&folder) != name {
        return Err(format!(
            "{} has a character in its name that the printed commands can't carry: choose \
             another folder with --out",
            shown(&folder)
        ));
    }
    Ok(folder)
}

fn person(identity: &str) -> Result<String, Stop> {
    parse_identity(identity)
        .map(|k| fingerprint(&k))
        .map_err(|_| Stop::Refused(format!("{} isn't an identity", clean(identity))))
}

fn days_left(until: u64, now: u64) -> String {
    format!("{} days", until.saturating_sub(now) / DAY)
}

/// A token that is about to be made, and what it replaces.
struct Planned {
    grant: TokenGrant,
    replaced: Vec<Entry>,
    known: bool,
}

/// Works out what a token for `grant` needs, from what the record knows of
/// its name. Its times are set here.
fn plan(record: &Record, mut grant: TokenGrant, days: u64, now: u64) -> Result<Planned, String> {
    let of_name = record.of(&grant.name);
    let holder = record.holder(&grant.name);
    let holds = holder.is_none_or(|h| h == grant.identity);
    let held = |e: &&Entry| e.gives && e.grant.identity == grant.identity;
    if !holds && of_name.iter().copied().any(|e| held(&e)) {
        // SPEC 13.2.1: a newer token would win the name back.
        return Err(format!(
            "this identity was replaced under the name {}, and gets no token for it any more",
            grant.name
        ));
    }
    // The directory takes a new identity only with a token issued later, and
    // so each token of a name is newer than the one before.
    // Not after a removed one dated further ahead than a directory takes it:
    // its date is whatever the thief of a key wrote.
    let ahead = now + TOKEN_SKEW_SECS;
    let counts = |e: &&&Entry| e.gives || e.grant.issued_at < ahead;
    let newest = of_name.iter().rev().find(counts);
    let after = newest.map_or(0, |e| e.grant.issued_at + 1);
    grant.issued_at = now.max(after);
    if grant.issued_at > ahead {
        return Err(
            "the newest token of this name was issued in the future: is this machine's \
                    clock right?"
                .into(),
        );
    }
    grant.expires_at = grant.issued_at + days * DAY;
    // A renewal finds what a run that was stopped left behind. A name that
    // changes hands takes every valid token with it, also one that was revoked
    // before: whether that revocation was ever sent isn't known.
    let replaced = of_name
        .iter()
        .filter(|e| e.grant.identity != grant.identity && e.grant.expires_at > now)
        .filter(|e| !holds || !e.revoked)
        .map(|e| (*e).clone())
        .collect();
    Ok(Planned {
        grant,
        replaced,
        known: holder.is_some(),
    })
}

fn issue(args: &Args, ctx: &mut Ctx<'_>) -> Result<String, Stop> {
    let (name, identity) = (args.need("name")?, args.need("identity")?);
    if !is_listing_name(name) {
        return Err(Stop::Refused(format!("{} isn't a name", clean(name))));
    }
    let print = person(identity)?;
    let domain = args.get("owner-domain");
    if let Some(d) = domain.filter(|d| !is_owner_domain(d)) {
        return Err(Stop::Refused(format!("{} isn't a domain", clean(d))));
    }
    let days: u64 = args.get("days").map_or(Ok(MAX_DAYS), |d| {
        d.parse()
            .ok()
            .filter(|d| (1..=MAX_DAYS).contains(d))
            .ok_or_else(|| Stop::Usage("--days is 1 to 90".into()))
    })?;
    let folder = out(args)?;
    let mut record = Record::open(Path::new(args.need("record")?))?;
    let key = signer(args, Some(&record), true)?;
    let grant = TokenGrant {
        directory: record.directory.clone(),
        name: name.to_owned(),
        identity: identity.to_owned(),
        owner_domain: domain.map(str::to_owned),
        issued_at: 0,
        expires_at: 0,
    };
    let planned = plan(&record, grant, days, ctx.now)?;
    let replaces = record.holder(name).filter(|old| *old != identity);
    let replaces = replaces.map(str::to_owned);
    let mut told = format!(
        "A token for\n  directory:    {}\n  name:         {name}\n  identity:     {identity}\n  \
         fingerprint:  {print}\n  owner domain: {}\n  valid for:    {}\n",
        record.directory,
        domain.unwrap_or("any"),
        days_left(planned.grant.expires_at, ctx.now),
    );
    if let Some(old) = &replaces {
        let _ = write!(
            told,
            "\nThe name is another identity's now, which this takes it from for good:\n  \
             identity:     {old}\n  fingerprint:  {}\nIts tokens that are still valid are \
             revoked: {}.",
            person(old)?,
            planned.replaced.len()
        );
    } else if !planned.known {
        told.push_str(
            "\nThe record doesn't say whose this name is. If it was given out before the record \
             was made, import its listing first: another identity may have it.",
        );
    }
    // A name that changes hands takes more than a habitual "yes".
    ctx.agreed(&told, if replaces.is_some() { name } else { "yes" })?;
    let token = key
        .issue_token(&ctx.rng, &planned.grant)
        .map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    let mut write = |file: &str, bytes: &[u8]| {
        let path = folder.join(file);
        files::create(&path, bytes, 0o644)?;
        files.push(shown(&path));
        Ok(())
    };
    let reason = "the name has another identity now";
    hand_out(
        &mut record,
        &key,
        &token,
        (&planned.replaced, reason),
        ctx.now,
        &mut write,
    )?;
    let mut said = String::from("Give this to the owner, who publishes with it:");
    let token_file = files.pop().unwrap_or_default();
    let _ = write!(said, "\n  {token_file}");
    if !files.is_empty() {
        let _ = write!(
            said,
            "\nThe other identity's tokens stay valid until the directory has these. Send them once \
             the new listing is published, so that the name is never empty; send them now if a \
             key was stolen:\n{}",
            send(&record.directory, &files)
        );
    }
    Ok(said)
}

/// The token's line in the record first, then the revocations of those it
/// replaces, and then the token itself: whatever stops this, no token is out
/// that the record doesn't know, and none whose predecessor has no revocation.
/// Those are marked as made only at the end. After a stop the next run makes
/// them again, and says that they have to be sent.
fn hand_out(
    record: &mut Record,
    key: &DirectoryKey,
    token: &ListingToken,
    (replaced, reason): (&[Entry], &str),
    now: u64,
    write: &mut Out<'_>,
) -> Result<(), String> {
    record.token(token, Source::Issued, now)?;
    let ids: Vec<_> = replaced.iter().map(|e| e.token_id).collect();
    sign_revocations(key, &ids, reason, now, write)?;
    let bytes = token.to_json().map_err(|e| e.to_string())?;
    let id = b64(&token.token_id);
    write(&format!("token-{}-{id}.json", token.grant.name), &bytes)?;
    if !ids.is_empty() {
        record.revoked(&ids, now)?;
    }
    Ok(())
}

fn sign_revocations(
    key: &DirectoryKey,
    ids: &[[u8; 16]],
    reason: &str,
    now: u64,
    write: &mut Out<'_>,
) -> Result<(), String> {
    for id in ids {
        let bytes = key
            .revoke_token(id, now, reason)
            .and_then(|r| r.to_json())
            .map_err(|e| e.to_string())?;
        write(&format!("revocation-{}-{now}.json", b64(id)), &bytes)?;
    }
    Ok(())
}

/// `path` in single quotes, for sh and for fish: [`out`] lets no backslash in.
fn quoted(path: &str) -> String {
    format!("'{}'", path.replace('\'', r"'\''"))
}

fn send(directory: &str, files: &[String]) -> String {
    let one = |f: &String| {
        format!(
            "  curl --fail-with-body -H 'content-type: application/json' --data-binary {} \
             https://{directory}/v0/revocations",
            quoted(&format!("@{f}"))
        )
    };
    files.iter().map(one).collect::<Vec<_>>().join("\n")
}

/// The tokens to revoke, and what the operator is shown of them.
struct Chosen {
    ids: Vec<[u8; 16]>,
    told: String,
    directory: Option<String>,
    /// To be recorded: found in a listing, and unknown so far.
    found: Option<ListingToken>,
}

fn row(id: &[u8; 16], grant: &TokenGrant, now: u64) -> Result<String, Stop> {
    Ok(format!(
        "\n  {}  {}  fingerprint {}, {} left",
        b64(id),
        grant.name,
        person(&grant.identity)?,
        days_left(grant.expires_at, now)
    ))
}

fn by_name(record: &Record, name: &str, now: u64) -> Result<Chosen, Stop> {
    // Those that were revoked before are taken again: whether that
    // revocation was ever sent isn't known, and a second one does no harm.
    let (valid, over): (Vec<_>, Vec<_>) = record
        .of(name)
        .into_iter()
        .partition(|e| e.grant.expires_at > now);
    if valid.is_empty() {
        return Err(Stop::Refused(format!(
            "the record has no valid token of the name {} ({} expired). Is its listing up? \
             Download it and use --listing",
            clean(name),
            over.len()
        )));
    }
    let mut told =
        format!("Every valid token of the name {name}, also one that hasn't been used yet:");
    for e in &valid {
        told.push_str(&row(&e.token_id, &e.grant, now)?);
    }
    Ok(Chosen {
        ids: valid.iter().map(|e| e.token_id).collect(),
        told,
        directory: Some(record.directory.clone()),
        found: None,
    })
}

fn by_listing(
    path: &str,
    key: &DirectoryKey,
    record: Option<&Record>,
    now: u64,
) -> Result<Chosen, Stop> {
    let token = listing(path)?.token().clone();
    let signed = match record {
        Some(record) => record.signed(&token),
        None => TrustedDirectory::new(&token.grant.directory, &[key.public_key()])
            .and_then(|trusted| token.verify(&trusted, token.grant.issued_at))
            .map_err(|e| e.to_string()),
    };
    signed.map_err(|e| format!("{}: {e}: nothing was signed", shown(Path::new(path))))?;
    let mut told = "The token of this listing:".to_owned();
    told.push_str(&row(&token.token_id, &token.grant, now)?);
    let (id, grant) = (&token.token_id, &token.grant);
    let holder = record.and_then(|r| r.holder(&grant.name));
    let others = record.map_or(0, |r| {
        let valid = |e: &&Entry| e.token_id != *id && e.grant.expires_at > now;
        r.of(&grant.name).into_iter().filter(valid).count()
    });
    if let Some(other) = holder.filter(|h| *h != grant.identity) {
        let _ = write!(
            told,
            "\nThe record has this name for another identity, and that stays so:\n  identity:     \
             {other}\n  fingerprint:  {}",
            person(other)?
        );
    } else if others > 0 {
        let _ = write!(
            told,
            "\nThe record has other valid tokens of this name ({others}): --name revokes them all."
        );
    }
    if record.is_some_and(|r| r.find(id).is_none()) {
        let _ = write!(told, "\nThe record doesn't know this token. {LEAKED}");
    }
    Ok(Chosen {
        ids: vec![token.token_id],
        told,
        directory: Some(token.grant.directory.clone()),
        found: Some(token),
    })
}

fn by_id(text: &str, record: Option<&Record>, now: u64) -> Result<Chosen, Stop> {
    let id = b64_decode_array(text, "token_id")
        .map_err(|_| Stop::Refused(format!("{} isn't a token id", clean(text))))?;
    let mut told = "This token:".to_owned();
    match record.and_then(|r| r.find(&id)) {
        Some(e) => told.push_str(&row(&id, &e.grant, now)?),
        None => {
            let _ = write!(told, "\n  {}  (nothing else is known of it)", b64(&id));
        }
    }
    Ok(Chosen {
        ids: vec![id],
        told,
        directory: record.map(|r| r.directory.clone()),
        found: None,
    })
}

fn revoke(args: &Args, ctx: &mut Ctx<'_>) -> Result<String, Stop> {
    let reason = args.need("reason")?;
    if !is_one_line_text(reason, MAX_REASON_CHARS) {
        return Err(Stop::Refused(
            "the reason is one line of 1 to 200 characters".into(),
        ));
    }
    let folder = out(args)?;
    let mut record = match args.get("record") {
        Some(path) => Some(Record::open(Path::new(path))?),
        None => None,
    };
    let key = signer(args, record.as_ref(), false)?;
    let chosen = match (args.get("name"), args.get("listing"), args.get("token-id")) {
        (Some(name), None, None) => {
            let Some(record) = &record else {
                return Err(Stop::Usage("--name needs --record".into()));
            };
            by_name(record, name, ctx.now)?
        }
        (None, Some(path), None) => by_listing(path, &key, record.as_ref(), ctx.now)?,
        (None, None, Some(id)) => by_id(id, record.as_ref(), ctx.now)?,
        _ => {
            return Err(Stop::Usage(
                "one of --name, --listing and --token-id is needed".into(),
            ));
        }
    };
    let told = format!(
        "To be revoked, for good, with the reason {reason:?}, which is public.\n{}",
        chosen.told
    );
    ctx.agreed(&told, "yes")?;
    let mut files = Vec::new();
    let mut write = |file: &str, bytes: &[u8]| {
        let path = folder.join(file);
        files::create(&path, bytes, 0o644)?;
        files.push(shown(&path));
        Ok(())
    };
    sign_revocations(&key, &chosen.ids, reason, ctx.now, &mut write)?;
    if let Some(record) = &mut record {
        if let Some(token) = &chosen.found {
            record.token(token, Source::Removed, ctx.now)?;
        }
        record.revoked(&chosen.ids, ctx.now)?;
    }
    let directory = chosen.directory.unwrap_or_else(|| "<directory>".into());
    Ok(format!(
        "Nothing is revoked until the directory has it. Send each one:\n{}",
        send(&directory, &files)
    ))
}

#[cfg(test)]
mod tests;
