//! The commands without the process around them: a time of the test's own,
//! and what the operator types. `directory/tests/token_tool.rs` runs the
//! program against a directory.

use std::fs;

use agentconnect_core::Identity;

use super::*;

const HOST: &str = "directory.example.org";
const NOW: u64 = 1_800_000_000;

/// The operator's directory: a key, a record and a place for the files.
struct Desk {
    dir: tempfile::TempDir,
    now: u64,
    runs: std::cell::Cell<u32>,
}

impl Desk {
    fn new() -> Self {
        let desk = Self {
            dir: tempfile::tempdir().unwrap(),
            now: NOW,
            runs: std::cell::Cell::new(0),
        };
        let public = desk.run(&["key", "create", "KEY"], "").unwrap();
        let made = desk.run(
            &[
                "record",
                "create",
                "--record",
                "REC",
                "--directory",
                HOST,
                "--public-key",
                &public,
            ],
            "",
        );
        assert!(made.unwrap().starts_with("made "));
        desk
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_owned()
    }

    /// Runs a command, with `KEY`, `REC` and `OUT` as this desk's, and what
    /// is typed. The answer, or why there is none, and what was shown.
    fn told(&self, args: &[&str], typed: &str) -> (Result<String, Stop>, String) {
        let args = args.iter().map(|a| match *a {
            "KEY" | "REC" => self.path(a).into(),
            "OUT" => self.dir.path().into(),
            other => OsString::from(other),
        });
        self.runs.set(self.runs.get() + 1);
        let mut said = Vec::new();
        let mut ctx = Ctx {
            now: self.now,
            rng: Rng::for_test(&format!("directory token run {}", self.runs.get())),
            input: &mut typed.as_bytes(),
            say: &mut said,
        };
        let done = run(args.collect::<Vec<_>>().into_iter(), &mut ctx);
        (done, String::from_utf8(said).unwrap())
    }

    fn run(&self, args: &[&str], typed: &str) -> Result<String, Stop> {
        self.told(args, typed).0
    }

    fn issue(
        &self,
        name: &str,
        to: &str,
        more: &[&str],
        typed: &str,
    ) -> (Result<String, Stop>, String) {
        let mut args = vec![
            "issue",
            "--key",
            "KEY",
            "--record",
            "REC",
            "--out",
            "OUT",
            "--name",
            name,
            "--identity",
            to,
        ];
        args.extend(more);
        self.told(&args, typed)
    }

    fn revoke(&self, more: &[&str], typed: &str) -> (Result<String, Stop>, String) {
        let mut args = vec!["revoke", "--key", "KEY", "--out", "OUT", "--reason", "spam"];
        args.extend(more);
        self.told(&args, typed)
    }

    /// The files whose names start like this.
    fn files(&self, start: &str) -> Vec<String> {
        let mut found: Vec<_> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with(start))
            .collect();
        found.sort();
        found
    }

    fn record(&self) -> Record {
        Record::open(Path::new(&self.path("REC"))).unwrap()
    }
}

fn someone(label: &str) -> String {
    Identity::generate(&Rng::for_test(label)).unwrap().id()
}

fn why(stopped: Result<String, Stop>) -> String {
    match stopped {
        Err(Stop::Refused(why) | Stop::Usage(why)) => why,
        Ok(done) => panic!("{done}"),
    }
}

#[test]
fn nothing_is_signed_unless_the_operator_agrees() {
    let desk = Desk::new();
    let ann = someone("ann");
    for typed in ["", "no\n", "y\n", "YES\n", "bot\n"] {
        let (done, told) = desk.issue("bot", &ann, &["--days=30"], typed);
        assert_eq!(why(done), "nothing was signed", "{typed:?}");
        assert!(told.contains("valid for:    30 days"), "{told}");
        assert!(told.contains("The record doesn't say whose this name is."));
        assert!(told.contains(&person(&ann).unwrap()));
    }
    assert!(desk.record().of("bot").is_empty());
    desk.issue("bot", &ann, &[], "yes\n").0.unwrap();
    let (done, told) = desk.revoke(&["--record", "REC", "--name", "bot"], "no\n");
    assert_eq!(why(done), "nothing was signed");
    assert!(
        told.contains(r#"the reason "spam", which is public"#),
        "{told}"
    );
    assert_eq!(desk.files("revocation-").len(), 0);
    assert!(!desk.record().of("bot")[0].revoked);
}

/// The name goes to another identity: every valid token of the old one is
/// revoked in the same step, and it gets none any more.
#[test]
fn a_replaced_identity_loses_its_tokens_and_gets_no_new_one() {
    let desk = Desk::new();
    let (ann, bob) = (someone("ann"), someone("bob"));
    for _ in 0..2 {
        desk.issue("bot", &ann, &[], "yes\n").0.unwrap();
    }
    let (done, told) = desk.issue("bot", &bob, &[], "yes\n");
    assert_eq!(why(done), "nothing was signed", "that takes the name");
    assert!(
        told.contains(&ann) && told.contains("revoked: 2."),
        "{told}"
    );
    let said = desk.issue("bot", &bob, &[], "bot\n").0.unwrap();
    assert_eq!(said.matches("/v0/revocations").count(), 2, "{said}");
    assert_eq!(desk.files("revocation-").len(), 2);
    let record = desk.record();
    let all = record.of("bot");
    let theirs = |e: &&&Entry| e.grant.identity == ann;
    assert!(all.iter().filter(theirs).all(|e| e.revoked));
    // All issued in the same second, and each newer all the same.
    let newest = all.last().unwrap();
    assert_eq!(
        (&newest.grant.identity, newest.grant.issued_at),
        (&bob, NOW + 2)
    );
    drop(record);
    let said = why(desk.issue("bot", &ann, &[], "bot\n").0);
    assert!(said.contains("was replaced under the name bot"), "{said}");
    // It may have another name, and the new one its renewal, which has
    // nothing more to revoke.
    desk.issue("other", &ann, &[], "yes\n").0.unwrap();
    let said = desk.issue("bot", &bob, &[], "yes\n").0.unwrap();
    assert!(!said.contains("revocations"), "{said}");
}

/// A stop after the record's line: no token is out, and the next run for the
/// new identity makes the revocations, and says that they have to be sent:
/// also if the first run got to write them.
#[test]
fn a_stop_leaves_an_entry_without_a_token() {
    let desk = Desk::new();
    let (ann, bob) = (someone("ann"), someone("bob"));
    desk.issue("bot", &ann, &[], "yes\n").0.unwrap();
    for stop_at in ["revocation-", "token-"] {
        let mut record = desk.record();
        let key = key::read(Path::new(&desk.path("KEY"))).unwrap();
        let grant = TokenGrant {
            directory: HOST.into(),
            name: "bot".into(),
            identity: bob.clone(),
            owner_domain: None,
            issued_at: 0,
            expires_at: 0,
        };
        let planned = plan(&record, grant, 90, NOW).unwrap();
        assert_eq!(planned.replaced.len(), 1, "{stop_at}");
        let token = key
            .issue_token(&Rng::for_test(stop_at), &planned.grant)
            .unwrap();
        let mut wrote = Vec::new();
        let stopped = hand_out(
            &mut record,
            &key,
            &token,
            (&planned.replaced, "replaced"),
            NOW,
            &mut |file, _| {
                if file.starts_with(stop_at) {
                    return Err("stopped".into());
                }
                wrote.push(file.to_owned());
                Ok(())
            },
        );
        assert_eq!(stopped, Err("stopped".into()));
        assert!(!wrote.iter().any(|f| f.starts_with("token-")));
        drop(record);
        let record = desk.record();
        assert!(record.find(&token.token_id).is_some());
        let old = record.of("bot")[0];
        assert!(!old.revoked, "{stop_at}: marked after the token only");
    }
    let said = desk.issue("bot", &bob, &[], "yes\n").0.unwrap();
    assert_eq!(said.matches("/v0/revocations").count(), 1, "{said}");
    assert!(desk.record().of("bot")[0].revoked);
}

/// The printed command is one command, whatever the folder's name is, and
/// names the file that was written.
#[test]
fn the_printed_command_carries_the_path_it_is_for() {
    let desk = Desk::new();
    desk.issue("bot", &someone("ann"), &[], "yes\n").0.unwrap();
    let revoke = |folder: &str| {
        let folder = desk.path(folder);
        fs::create_dir(&folder).unwrap();
        let args = ["revoke", "--key", "KEY", "--record", "REC"];
        let more = ["--name", "bot", "--reason", "x", "--out", &folder];
        (desk.run(&[&args[..], &more].concat(), "yes\n"), folder)
    };
    for odd in ["it's; echo INJECTED; '", "a b", "$(echo x)`echo y`"] {
        let (said, folder) = revoke(odd);
        let said = said.unwrap();
        let (_, commands) = said.split_once('\n').unwrap();
        let shell = std::process::Command::new("sh")
            .args([
                "-c",
                &format!("curl() {{ printf '%s\\n' \"$@\"; }}\n{commands}"),
            ])
            .output()
            .unwrap();
        let given = String::from_utf8(shell.stdout).unwrap();
        let given: Vec<_> = given.lines().collect();
        assert_eq!(given.len(), 6, "{given:?}");
        let file = given[4].strip_prefix('@').unwrap();
        assert!(file.starts_with(&folder), "{file}");
        assert!(Path::new(file).is_file(), "{file}");
    }
    for odd in ["a\\b", "a\nb"] {
        let (said, folder) = revoke(odd);
        assert!(why(said).contains("choose another folder"), "{odd:?}");
        assert_eq!(fs::read_dir(folder).unwrap().count(), 0);
    }
}

/// The token's line can't be written: nothing leaves the program.
#[test]
fn no_token_leaves_without_its_entry() {
    let desk = Desk::new();
    let mut record = desk.record();
    let key = key::read(Path::new(&desk.path("KEY"))).unwrap();
    let grant = TokenGrant {
        directory: HOST.into(),
        name: "bot".into(),
        identity: someone("ann"),
        owner_domain: None,
        issued_at: NOW,
        expires_at: NOW + DAY,
    };
    let token = key.issue_token(&Rng::for_test("t"), &grant).unwrap();
    record.token(&token, Source::Issued, NOW).unwrap();
    record.read_only_for_test(Path::new(&desk.path("REC")));
    let mut other = token.clone();
    other.token_id[0] ^= 1;
    let mut wrote = 0;
    let stopped = hand_out(&mut record, &key, &other, (&[], ""), NOW, &mut |_, _| {
        wrote += 1;
        Ok(())
    });
    assert!(stopped.is_err());
    assert_eq!(wrote, 0);
}

#[test]
fn a_name_is_revoked_with_every_token_that_is_still_valid() {
    let mut desk = Desk::new();
    let ann = someone("ann");
    desk.issue("bot", &ann, &["--days", "1"], "yes\n")
        .0
        .unwrap();
    desk.now += 2 * DAY;
    for _ in 0..2 {
        desk.issue("bot", &ann, &["--owner-domain", "example.org"], "yes\n")
            .0
            .unwrap();
    }
    desk.issue("other", &ann, &[], "yes\n").0.unwrap();
    let named = ["--record", "REC", "--name", "bot"];
    let (done, told) = desk.revoke(&named, "yes\n");
    done.unwrap();
    assert!(
        told.contains("also one that hasn't been used yet"),
        "{told}"
    );
    assert_eq!(desk.files("revocation-").len(), 2, "not the expired one");
    assert!(!desk.record().of("other")[0].revoked);
    // Again, in case the first ones were never sent.
    desk.now += 1;
    desk.revoke(&named, "yes\n").0.unwrap();
    assert_eq!(desk.files("revocation-").len(), 4);
    // Whoever takes the name over later gets those once more.
    desk.now += 1;
    desk.issue("bot", &someone("bob"), &[], "bot\n").0.unwrap();
    assert_eq!(desk.files("revocation-").len(), 6);
    let said = why(desk
        .revoke(&["--record", "REC", "--name", "none"], "yes\n")
        .0);
    assert!(said.contains("use --listing"), "{said}");
}

#[test]
fn a_token_id_is_revoked_with_and_without_the_record() {
    let desk = Desk::new();
    desk.issue("bot", &someone("ann"), &[], "yes\n").0.unwrap();
    let id = b64(&desk.record().of("bot")[0].token_id);
    let (done, told) = desk.revoke(&["--token-id", &id], "yes\n");
    assert!(told.contains("nothing else is known of it"), "{told}");
    assert!(done.unwrap().contains("https://<directory>/v0/revocations"));
    assert!(!desk.record().of("bot")[0].revoked);
    fs::remove_file(desk.path(&desk.files("revocation-")[0])).unwrap();
    let (done, told) = desk.revoke(&["--record", "REC", "--token-id", &id], "yes\n");
    assert!(told.contains("bot  fingerprint"), "{told}");
    assert!(
        done.unwrap()
            .contains(&format!("https://{HOST}/v0/revocations"))
    );
    assert!(desk.record().of("bot")[0].revoked);
}

#[test]
fn a_key_that_isnt_the_expected_one_signs_nothing() {
    let desk = Desk::new();
    let mine = desk.run(&["key", "show", "KEY"], "").unwrap();
    let ann = someone("ann");
    let other = Desk::new();
    let theirs = b64(&DirectoryKey::generate(&Rng::for_test("theirs"))
        .unwrap()
        .public_key());
    let said = why(desk
        .issue("bot", &ann, &["--expect-key", &theirs], "yes\n")
        .0);
    assert!(
        said.contains("not the one expected: nothing was signed"),
        "{said}"
    );
    desk.issue("bot", &ann, &["--expect-key", &mine], "yes\n")
        .0
        .unwrap();
    // The record is for a new key now: the old one signs no token, and still
    // takes one back.
    desk.run(
        &[
            "record",
            "add-key",
            "--record",
            "REC",
            "--public-key",
            &theirs,
        ],
        "",
    )
    .unwrap();
    let said = why(desk.issue("bot", &ann, &[], "yes\n").0);
    assert!(said.contains("was replaced"), "{said}");
    desk.revoke(&["--record", "REC", "--name", "bot"], "yes\n")
        .0
        .unwrap();
    drop(other);
}

/// The newest token of the name is dated ahead: a small lead is made up for,
/// a large one means that a clock is wrong.
#[test]
fn a_clock_that_was_put_back_is_noticed() {
    let mut desk = Desk::new();
    let ann = someone("ann");
    desk.issue("bot", &ann, &[], "yes\n").0.unwrap();
    desk.now -= 299;
    desk.issue("bot", &ann, &[], "yes\n").0.unwrap();
    assert_eq!(desk.record().of("bot")[1].grant.issued_at, NOW + 1);
    for who in [ann, someone("bob")] {
        let said = why(desk.issue("bot", &who, &[], "yes\n").0);
        assert!(said.contains("clock right?"), "{said}");
    }
}

#[test]
fn what_is_typed_wrong_is_refused_before_anything_is_signed() {
    let desk = Desk::new();
    let ann = someone("ann");
    let steer = format!("a{}[2J", '\u{1b}');
    for (name, to, more, said) in [
        ("No Slug", &ann[..], &[][..], "No Slug isn't a name"),
        (&steer, &ann, &[], "a?[2J isn't a name"),
        ("bot", "ann", &[], "ann isn't an identity"),
        (
            "bot",
            &ann,
            &["--owner-domain", "x y"],
            "x y isn't a domain",
        ),
        ("bot", &ann, &["--days", "0"], "--days is 1 to 90"),
        ("bot", &ann, &["--days", "91"], "--days is 1 to 90"),
        ("bot", &ann, &["--days", "x"], "--days is 1 to 90"),
        ("bot", &ann, &["--secret", "x"], "unknown option --secret"),
        ("bot", &ann, &["more"], r#"unexpected argument "more""#),
    ] {
        assert_eq!(why(desk.issue(name, to, more, "yes\n").0), said);
    }
    let long = "x".repeat(201);
    for (args, said) in [
        (&["--name", "bot"][..], "--name needs --record"),
        (&[], "one of --name, --listing and --token-id is needed"),
        (&["--name", "bot", "--token-id", "x"], "one of --name"),
        (&["--token-id", "x"], "x isn't a token id"),
        (&["--listing", "KEY"], "isn't a listing"),
        (&["--listing", "/none/x"], "No such file"),
    ] {
        let told = why(desk.revoke(args, "yes\n").0);
        assert!(told.contains(said), "{told}");
    }
    for reason in ["", "two\nlines", &long] {
        let args = [
            "revoke",
            "--key",
            "KEY",
            "--token-id",
            "x",
            "--reason",
            reason,
        ];
        assert!(why(desk.run(&args, "")).contains("the reason is one line"));
    }
    for (args, said) in [
        (&[][..], r#"unknown command """#),
        (&["sign"], r#"unknown command "sign""#),
        (&["key"], r#"unknown command key """#),
        (&["record", "drop"], r#"unknown command record "drop""#),
        (
            &["record", "import", "--record", "REC"],
            "no listing is given",
        ),
        (&["key", "create"], "one file is needed"),
        (&["issue", "--name", "bot"], "--identity is missing"),
    ] {
        assert_eq!(why(desk.run(args, "")), said);
    }
}
