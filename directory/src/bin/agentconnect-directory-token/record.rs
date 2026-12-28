//! The record of the tokens that were issued for one directory: a line of
//! JSON for each, only ever added to. Nothing in it is secret, but who may
//! have a name follows from it, so nobody else may change it.
//!
//! A token's line is on disk before the token is handed out: a stop between
//! the two leaves a line without a token, never a token without a line.

use std::collections::BTreeSet;
use std::fs::{File, TryLockError};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use agentconnect_core::encoding::{b64, b64_decode_array};
use agentconnect_core::listing::{
    ListingToken, TokenGrant, TrustedDirectory, directory_key_id, is_listing_name,
};
use serde::{Deserialize, Serialize};

use crate::files;
use crate::key::public;

/// How the record came to know a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// It was signed here.
    Issued,
    /// It was in a listing that the operator took in.
    Imported,
    /// It was in a listing that was to be removed. Whoever has a copy of the
    /// key could have made it, so it gives nobody the name.
    Removed,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Line {
    /// The first line.
    Record { v: u64, directory: String, at: u64 },
    /// An operator key; the last one listed signs new tokens.
    Key { public_key: String, at: u64 },
    /// A token was signed here, or found in a listing. A second line for the
    /// same token can only make it one that gives its identity the name.
    Token {
        token_id: String,
        name: String,
        identity: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_domain: Option<String>,
        issued_at: u64,
        expires_at: u64,
        key_id: String,
        source: Source,
        at: u64,
    },
    /// A revocation of the token was signed. Whether it was sent isn't known.
    Revoked { token_id: String, at: u64 },
}

/// A token in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub token_id: [u8; 16],
    pub grant: TokenGrant,
    pub revoked: bool,
    /// Whether it gives its identity the name.
    pub gives: bool,
}

/// The record, open and held by this process alone.
#[derive(Debug)]
pub struct Record {
    file: File,
    shown: String,
    pub directory: String,
    keys: Vec<[u8; 32]>,
    entries: Vec<Entry>,
    /// Tokens a revocation was signed for, those not recorded among them.
    revoked: BTreeSet<[u8; 16]>,
}

fn to_line(line: &Line) -> Result<String, String> {
    let mut text = serde_json::to_string(line).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

/// Makes the record of the tokens for `directory`, signed with the key whose
/// public half is `key`.
pub fn create(path: &Path, directory: &str, key: &[u8; 32], now: u64) -> Result<(), String> {
    TrustedDirectory::new(directory, &[*key]).map_err(|e| e.to_string())?;
    let first = to_line(&Line::Record {
        v: 0,
        directory: directory.to_owned(),
        at: now,
    })?;
    let second = to_line(&Line::Key {
        public_key: b64(key),
        at: now,
    })?;
    files::create(path, format!("{first}{second}").as_bytes(), 0o600)
}

impl Record {
    /// Opens the record and keeps every other run of this program out of it.
    pub fn open(path: &Path) -> Result<Self, String> {
        let shown = files::shown(path);
        let mut file = files::open_own(path, false, true)?;
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => format!("{shown} is in use by another run"),
            TryLockError::Error(e) => format!("{shown}: {e}"),
        })?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| format!("{shown}: {e}"))?;
        let mut record = Self {
            file,
            shown,
            directory: String::new(),
            keys: Vec::new(),
            entries: Vec::new(),
            revoked: BTreeSet::new(),
        };
        let whole = text.rfind('\n').map_or(0, |n| n + 1);
        for (n, line) in text[..whole].lines().enumerate() {
            record
                .take(n == 0, line)
                .map_err(|()| format!("{}: line {} can't be read", record.shown, n + 1))?;
        }
        if record.keys.is_empty() {
            return Err(format!("{} isn't a record of tokens", record.shown));
        }
        if whole < text.len() {
            record.mend(&text[whole..], whole)?;
        }
        Ok(record)
    }

    /// The end of a file whose last line has no end: a run was stopped while
    /// it wrote the line, and handed nothing out. An editor may also have
    /// dropped the end of a whole line, which stays.
    fn mend(&mut self, rest: &str, from: usize) -> Result<(), String> {
        let from = u64::try_from(from).map_err(|e| e.to_string())?;
        let kept = self.take(false, rest).is_ok();
        let mended = if kept {
            self.file.write_all(b"\n")
        } else {
            self.file
                .set_len(from)
                .and_then(|()| self.file.seek(SeekFrom::Start(from)).map(drop))
        };
        mended
            .and_then(|()| self.file.sync_all())
            .map_err(|e| format!("{}: {e}", self.shown))
    }

    fn take(&mut self, first: bool, line: &str) -> Result<(), ()> {
        let line: Line = serde_json::from_str(line).map_err(|_| ())?;
        match line {
            Line::Record {
                v: 0, directory, ..
            } if first => self.directory = directory,
            Line::Key { public_key, .. } if !first => {
                let key = public(&public_key).map_err(|_| ())?;
                TrustedDirectory::new(&self.directory, &[key]).map_err(|_| ())?;
                self.keys.push(key);
            }
            Line::Token {
                token_id,
                name,
                identity,
                owner_domain,
                issued_at,
                expires_at,
                source,
                ..
            } if !first && is_listing_name(&name) => {
                let token_id = b64_decode_array(&token_id, "token_id").map_err(|_| ())?;
                let gives = source != Source::Removed;
                if let Some(known) = self.entries.iter_mut().find(|e| e.token_id == token_id) {
                    known.gives |= gives;
                    return Ok(());
                }
                self.entries.push(Entry {
                    token_id,
                    grant: TokenGrant {
                        directory: self.directory.clone(),
                        name,
                        identity,
                        owner_domain,
                        issued_at,
                        expires_at,
                    },
                    revoked: self.revoked.contains(&token_id),
                    gives,
                });
            }
            Line::Revoked { token_id, .. } if !first => {
                let id = b64_decode_array(&token_id, "token_id").map_err(|_| ())?;
                self.revoked.insert(id);
                for e in self.entries.iter_mut().filter(|e| e.token_id == id) {
                    e.revoked = true;
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }

    /// Adds `lines`, on disk when this returns.
    fn add(&mut self, lines: &[Line]) -> Result<(), String> {
        let text: String = lines.iter().map(to_line).collect::<Result<_, _>>()?;
        self.file
            .write_all(text.as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|e| format!("{}: {e}", self.shown))?;
        for line in text.lines() {
            self.take(false, line)
                .map_err(|()| format!("{}: a line can't be read back", self.shown))?;
        }
        Ok(())
    }

    /// Records `token`, unless it is there.
    pub fn token(
        &mut self,
        token: &ListingToken,
        source: Source,
        now: u64,
    ) -> Result<bool, String> {
        let known = self.find(&token.token_id);
        if known.is_some_and(|e| e.gives || source == Source::Removed) {
            return Ok(false);
        }
        let g = &token.grant;
        self.add(&[Line::Token {
            token_id: b64(&token.token_id),
            name: g.name.clone(),
            identity: g.identity.clone(),
            owner_domain: g.owner_domain.clone(),
            issued_at: g.issued_at,
            expires_at: g.expires_at,
            key_id: b64(&token.key_id),
            source,
            at: now,
        }])?;
        Ok(true)
    }

    /// Revocations of these tokens were signed.
    pub fn revoked(&mut self, ids: &[[u8; 16]], now: u64) -> Result<(), String> {
        let line = |id: &[u8; 16]| Line::Revoked {
            token_id: b64(id),
            at: now,
        };
        self.add(&ids.iter().map(line).collect::<Vec<_>>())
    }

    /// Another operator key, which signs the new tokens from now on.
    pub fn add_key(&mut self, key: &[u8; 32], now: u64) -> Result<(), String> {
        TrustedDirectory::new(&self.directory, &[*key]).map_err(|e| e.to_string())?;
        if self.keys.contains(key) {
            return Err(format!("{} has this key already", self.shown));
        }
        self.add(&[Line::Key {
            public_key: b64(key),
            at: now,
        }])
    }

    /// Refuses a key that isn't in the record, and for a `new` token one that
    /// was replaced.
    pub fn accepts(&self, key: &[u8; 32], new: bool) -> Result<(), String> {
        if !self.keys.contains(key) {
            return Err(format!(
                "{} is for another key than the key file's {}: nothing was signed",
                self.shown,
                b64(key)
            ));
        }
        if new && self.keys.last() != Some(key) {
            return Err(format!(
                "the key {} was replaced, and signs no new tokens: nothing was signed",
                b64(key)
            ));
        }
        Ok(())
    }

    /// Whether one of the record's keys signed `token` for its directory,
    /// whatever the time is.
    pub fn signed(&self, token: &ListingToken) -> Result<(), String> {
        let Some(key) = self
            .keys
            .iter()
            .find(|k| directory_key_id(k) == token.key_id)
        else {
            return Err("its token is signed with a key that isn't in the record".into());
        };
        TrustedDirectory::new(&self.directory, &[*key])
            .and_then(|trusted| token.verify(&trusted, token.grant.issued_at))
            .map_err(|e| e.to_string())
    }

    /// Every token of `name`, the oldest first.
    pub fn of(&self, name: &str) -> Vec<&Entry> {
        let mut all: Vec<_> = self
            .entries
            .iter()
            .filter(|e| e.grant.name == name)
            .collect();
        all.sort_by_key(|e| e.grant.issued_at);
        all
    }

    /// Whose `name` is: the identity of its newest token that gives it.
    pub fn holder(&self, name: &str) -> Option<&str> {
        let all = self.of(name);
        let newest = all.into_iter().rev().find(|e| e.gives);
        newest.map(|e| e.grant.identity.as_str())
    }

    /// Writing to the record fails from now on.
    #[cfg(test)]
    pub fn read_only_for_test(&mut self, path: &Path) {
        self.file = File::open(path).unwrap();
    }

    pub fn find(&self, id: &[u8; 16]) -> Option<&Entry> {
        self.entries.iter().find(|e| e.token_id == *id)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use agentconnect_core::Identity;
    use agentconnect_core::listing::DirectoryKey;
    use agentconnect_core::rng::Rng;

    use super::*;

    const HOST: &str = "directory.example.org";

    fn made() -> (tempfile::TempDir, PathBuf, DirectoryKey, ListingToken) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record");
        let rng = Rng::for_test("directory token record");
        let key = DirectoryKey::generate(&rng).unwrap();
        create(&path, HOST, &key.public_key(), 1).unwrap();
        let grant = TokenGrant {
            directory: HOST.into(),
            name: "bot".into(),
            identity: Identity::generate(&rng).unwrap().id(),
            owner_domain: None,
            issued_at: 10,
            expires_at: 20,
        };
        let token = key.issue_token(&rng, &grant).unwrap();
        (dir, path, key, token)
    }

    #[test]
    fn what_was_added_is_read_back() {
        let (_dir, path, key, token) = made();
        let mut record = Record::open(&path).unwrap();
        assert!(record.token(&token, Source::Issued, 10).unwrap());
        assert!(!record.token(&token, Source::Imported, 11).unwrap(), "once");
        record.revoked(&[token.token_id], 12).unwrap();
        drop(record);
        let record = Record::open(&path).unwrap();
        assert_eq!(record.directory, HOST);
        let expected = Entry {
            token_id: token.token_id,
            grant: token.grant.clone(),
            revoked: true,
            gives: true,
        };
        assert_eq!(record.of("bot"), [&expected]);
        assert_eq!(record.find(&token.token_id), Some(&expected));
        assert!(record.of("other").is_empty());
        record.accepts(&key.public_key(), true).unwrap();
        record.signed(&token).unwrap();
    }

    #[test]
    fn a_second_run_waits_for_nothing_and_is_refused() {
        let (_dir, path, ..) = made();
        let first = Record::open(&path).unwrap();
        assert!(Record::open(&path).unwrap_err().contains("another run"));
        drop(first);
        Record::open(&path).unwrap();
    }

    /// A run that was stopped while it wrote leaves part of a line. The next
    /// one drops it, and what it adds is whole.
    #[test]
    fn a_line_cut_off_anywhere_is_dropped() {
        let (_dir, path, _, token) = made();
        let before = fs::read_to_string(&path).unwrap();
        Record::open(&path)
            .unwrap()
            .token(&token, Source::Issued, 10)
            .unwrap();
        let whole = fs::read_to_string(&path).unwrap();
        for cut in before.len()..=whole.len() {
            fs::write(&path, &whole[..cut]).unwrap();
            // A line that lacks only its end is all there.
            let there = cut + 1 >= whole.len();
            let mut record = Record::open(&path).unwrap();
            assert_eq!(record.of("bot").len(), usize::from(there), "{cut}");
            record.token(&token, Source::Issued, 10).unwrap();
            drop(record);
            assert_eq!(fs::read_to_string(&path).unwrap(), whole, "{cut}");
        }
    }

    #[test]
    fn a_file_that_isnt_a_record_is_refused() {
        let (_dir, path, _, token) = made();
        let good = fs::read_to_string(&path).unwrap();
        let (first, second) = good.split_once('\n').unwrap();
        let bad_token = format!(
            r#"{{"type":"token","token_id":"{}","name":"No Slug","identity":"x","issued_at":1,"expires_at":2,"key_id":"","source":"issued","at":1}}"#,
            b64(&token.token_id)
        );
        for bad in [
            String::new(),
            "x\n".to_owned(),
            format!("{first}\n"),
            second.to_owned(),
            format!("{first}\n{first}\n"),
            good.replace(r#""v":0"#, r#""v":1"#),
            good.replace(r#""v":0"#, r#""v":0,"more":1"#),
            format!(
                "{good}{}\n",
                second.replace("public_key\":\"", "public_key\":\"x")
            ),
            format!("{good}{bad_token}\n"),
            format!("{good}{{\"type\":\"revoked\",\"token_id\":\"x\",\"at\":1}}\n"),
            format!("{good}\n{second}\n"),
        ] {
            fs::write(&path, &bad).unwrap();
            assert!(Record::open(&path).is_err(), "{bad}");
            assert_eq!(fs::read_to_string(&path).unwrap(), bad, "nothing is lost");
        }
        assert!(create(&path, HOST, &[1; 32], 1).is_err());
        assert!(
            create(
                &path,
                "Not A Host",
                &DirectoryKey::generate(&Rng::for_test("k"))
                    .unwrap()
                    .public_key(),
                1
            )
            .is_err()
        );
    }

    #[test]
    fn the_newest_key_alone_signs_new_tokens() {
        let (_dir, path, old, token) = made();
        let new = DirectoryKey::generate(&Rng::for_test("the next key")).unwrap();
        let mut record = Record::open(&path).unwrap();
        let said = record.accepts(&new.public_key(), false).unwrap_err();
        assert!(said.contains("another key"), "{said}");
        record.add_key(&new.public_key(), 5).unwrap();
        assert!(record.add_key(&old.public_key(), 5).is_err(), "it is there");
        drop(record);
        let record = Record::open(&path).unwrap();
        record.accepts(&new.public_key(), true).unwrap();
        record.accepts(&old.public_key(), false).unwrap();
        let said = record.accepts(&old.public_key(), true).unwrap_err();
        assert!(said.contains("replaced"), "{said}");
        record.signed(&token).unwrap();
        // Another operator's token, and one changed after it was signed.
        let other = DirectoryKey::generate(&Rng::for_test("another operator")).unwrap();
        let stranger = other
            .issue_token(&Rng::for_test("stranger"), &token.grant)
            .unwrap();
        assert!(
            record
                .signed(&stranger)
                .unwrap_err()
                .contains("isn't in the record")
        );
        let mut changed = token.clone();
        changed.grant.name = "other".into();
        assert!(record.signed(&changed).is_err());
    }
}
