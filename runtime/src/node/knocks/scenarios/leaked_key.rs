//! Step 3 of `docs/leaked-key.md` as a contact's node sees it: the old
//! identity goes into `revoked` in the owner domain's file, and what a rule
//! for that domain let in ends. The file's text is the guide's own, and the
//! clock goes from one wake-up of the knock timer to the next, so the limits
//! in the guide's last table are those of the node's own schedule.

use super::*;

/// The two listings: a knock on each is a request of its own.
const LISTINGS: [&str; 2] = ["alice", "carol"];
const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

fn listed(agents: &[&Knocker]) -> Value {
    agents
        .iter()
        .map(|a| json!({"identity": a.identity}))
        .collect()
}

/// `file` without its last brace, as after a slip while editing it.
fn without_its_end(file: &str) -> String {
    let broken = file.strip_suffix('}').unwrap().to_owned();
    assert!(serde_json::from_str::<Value>(&broken).is_err());
    broken
}

/// The owner file that the guide shows, for `identity`, revoked at `at`, with
/// `others` that the domain still lists.
fn guides_file(identity: &str, at: u64, others: &[&Knocker]) -> String {
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/leaked-key.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    let (_, rest) = guide.split_once("```json\n").unwrap();
    let (shown, rest) = rest.split_once("```").unwrap();
    assert!(!rest.contains("```json"), "the guide shows one file");
    let mut file: Value = serde_json::from_str(shown).unwrap();
    let entry = &mut file["revoked"][0];
    assert_eq!(entry["identity"], "ac:v0:...");
    entry["identity"] = json!(identity);
    entry["revoked_at"] = json!(at);
    assert_eq!(file["identities"], json!([]));
    file["identities"] = listed(others);
    file.to_string()
}

impl World {
    fn serve(&self, file: &str) {
        file.clone_into(&mut self.file.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Seconds since the start.
    fn since(&self) -> u64 {
        u64::try_from(self.node.now_secs()).unwrap() - START
    }

    /// Lets the time pass to `until` seconds after the start, with a pass of
    /// the knock timer whenever it asked for one, and none in between.
    async fn runs_until(&self, until: u64) {
        let host = NodeKnockHost::new(&self.node).unwrap();
        let timer = OwnerKnocks::new(host).unwrap();
        for _ in 0..1_000 {
            let due = timer.next_due().unwrap();
            let due = due.map(|at| u64::try_from(at).unwrap().saturating_sub(START));
            let Some(due) = due.filter(|at| *at <= until) else {
                self.clock
                    .advance(Duration::from_secs(until - self.since()));
                return;
            };
            let wait = due.saturating_sub(self.since());
            self.clock.advance(Duration::from_secs(wait));
            timer.step().await.unwrap();
        }
        panic!("the timer doesn't come to rest");
    }

    /// `from` knocks on the listing number `n`, and the timer runs.
    async fn asks(&self, n: usize, from: &Knocker) {
        self.knock(&self.doors[n], from, Some(DOMAIN)).await;
        self.pass().await;
    }

    /// Whoever a rule approved is in: a member of the group made for it.
    fn enters(&self) {
        self.run(
            "UPDATE knock_requests SET status = 'approved' WHERE status = 'approving'",
            &[],
        );
        self.run(
            "INSERT OR IGNORE INTO members (group_id, identity) SELECT group_id, identity \
             FROM auto_connections",
            &[],
        );
    }

    /// Why each connection that a rule made is ending, empty for one that stays.
    fn endings(&self) -> Vec<String> {
        self.texts("SELECT ending FROM auto_connections ORDER BY rowid")
    }
}

/// A contact with a rule for the domain, whose file lists the old identity and
/// a colleague's.
fn contact(on_revoke: &str) -> (World, Knocker, Knocker) {
    let w = world(&LISTINGS);
    let fields = json!({"domains": [DOMAIN], "on_revoke": on_revoke});
    w.rule("partners", "owner_domain", 10, &fields);
    let (old, colleague) = (w.knocker("old"), w.knocker("colleague"));
    w.serve(&json!({"v": 0, "identities": listed(&[&old, &colleague])}).to_string());
    (w, old, colleague)
}

/// The rule lets the old identity in for less than five minutes after the
/// change, by what a request of somebody else made the node read. Whoever got
/// in like that is out again after the next check.
#[tokio::test]
async fn a_rule_stops_letting_the_old_identity_in_after_five_minutes() {
    for (at, status, check) in [
        (5 * MINUTE - 1, "approving", "vouches"),
        (5 * MINUTE, "pending", "revoked"),
    ] {
        let (w, old, colleague) = contact("remove");
        w.asks(0, &colleague).await;
        w.enters();
        w.clock.advance(Duration::from_secs(1));
        w.serve(&guides_file(&old.identity, START + 1, &[&colleague]));
        w.runs_until(at).await;
        w.asks(1, &old).await;
        assert_eq!(w.knocks("status"), ["approved", status], "at {at}");
        assert_eq!(w.knocks("owner_check")[1], check, "at {at}");
        w.enters();
        w.runs_until(at + 6 * HOUR).await;
        let ended = ["", "owner_domain_revoked"];
        let made = w.endings().len();
        assert_eq!(w.endings(), ended[..made], "at {at}");
        assert_eq!(made, if status == "approving" { 2 } else { 1 });
    }
}

/// What the rule let in ends six hours after the file was last read, or stays
/// if the rule says so. The person hears of it once, either way.
#[tokio::test]
async fn a_connection_ends_at_the_next_check_or_stays_with_leave() {
    for (on_revoke, ending) in [("remove", "owner_domain_revoked"), ("leave", "")] {
        let (w, old, _) = contact(on_revoke);
        w.asks(0, &old).await;
        assert_eq!(w.knocks("rule"), ["partners"]);
        w.enters();
        w.clock.advance(Duration::from_secs(1));
        w.serve(&guides_file(&old.identity, START + 1, &[]));
        w.runs_until(6 * HOUR - 1).await;
        assert_eq!(w.endings(), [""]);
        assert_eq!(w.fetched_at().len(), 1);

        w.runs_until(6 * HOUR).await;
        assert_eq!(w.endings(), [ending], "{on_revoke}");
        w.runs_until(9 * DAY).await;
        assert_eq!(w.endings(), [ending], "{on_revoke}");
        let told = w.events("owner_domain_revoked");
        assert_eq!(told.len(), 1, "{on_revoke}");
        let told: Value = serde_json::from_str(&told[0]).unwrap();
        assert_eq!(told["result"], "revoked");
        assert_eq!(told["on_revoke"], on_revoke);
    }
}

/// While the file can't be fetched, the old identity's request waits for the
/// person. A connection ends at the first check that comes a week or more
/// after the last one that vouched: an hour after the week here, where a
/// request an hour in made the node try, and the checks count from there.
#[tokio::test]
async fn with_the_checks_blocked_a_connection_lasts_a_week() {
    for asks in [false, true] {
        let (w, old, colleague) = contact("remove");
        w.asks(0, &colleague).await;
        w.enters();
        w.serve(UNREACHABLE);
        let mut end = 7 * DAY;
        if asks {
            w.runs_until(HOUR).await;
            w.asks(1, &old).await;
            assert_eq!(w.knocks("status"), ["approved", "pending"]);
            assert_eq!(w.knocks("owner_check")[1], "failed");
            end += HOUR;
        }
        w.runs_until(end - 1).await;
        assert_eq!(w.endings(), [""], "asks: {asks}");
        w.runs_until(end).await;
        assert_eq!(w.endings(), ["owner_domain_revoked"], "asks: {asks}");
    }
}

/// A file that isn't valid JSON revokes nothing: the connection stays until a
/// check finds the file mended.
#[tokio::test]
async fn a_file_that_cant_be_read_revokes_nothing() {
    let (w, old, _) = contact("remove");
    w.asks(0, &old).await;
    w.enters();
    let file = guides_file(&old.identity, START, &[]);
    w.serve(&without_its_end(&file));
    w.runs_until(DAY).await;
    assert_eq!(w.fetched_at().len(), 5);
    assert_eq!(w.endings(), [""]);
    w.serve(&file);
    w.runs_until(DAY + 6 * HOUR).await;
    assert_eq!(w.endings(), ["owner_domain_revoked"]);
}
