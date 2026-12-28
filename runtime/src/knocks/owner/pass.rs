//! The knock timer's pass on the door owner's side (`KnockService.step`):
//! what lapses, the knocks that waited for an owner domain's check settled
//! once a fetch is in, the rules' connections that end, the rules'
//! decisions carried out, the purges, and when the next pass is due.
//!
//! The knocker's side of the pass, a sent knock that never got its
//! Welcome (`lapse_due`), is the host's: the knocker's knocks.

use super::{Abort, KnockOwnerHost, OwnerKnocks, UNDECIDED, event, in_tx, obj, received, s};
use crate::inbound::Failure;
use crate::introductions;
use crate::ledger::{self, Ledger};
use crate::owner_domains::{self, OpenAuto};
use crate::platform::{StorageError, Tx};
use crate::policy::Verdict;
use crate::store::knocks::{self, KnockRequestRow};
use crate::store::{budgets, knockers, ledger as ledger_rows, owner_domains as table, trust};
use crate::trust::identity_fingerprint;

use super::GIVE_UP_SECS;

/// A day, in seconds.
const DAY: i64 = 86_400;

/// Ended knocks and decided requests are kept a week (`RETENTION_SECS`).
pub const RETENTION_SECS: i64 = 7 * DAY;

/// What settling a knock that waited for its owner domain's check did
/// (`_settle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// A rule approved it: carried out soon after.
    Auto,
    /// Dropped at an open door's cap.
    Dropped,
    /// It waits for the human.
    Pending,
}

/// How soon a purge is looked at again that waits for the clock to be believed.
const HELD_BACK_SECS: i64 = 3600;

impl Settled {
    /// As the Python names it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dropped => "dropped",
            Self::Pending => "pending",
        }
    }
}

impl<H: KnockOwnerHost> OwnerKnocks<H> {
    /// One pass of the knock timer (`step`): lapse what is due, settle the
    /// knocks a fetch decided, end the rules' connections that are due,
    /// carry out the rules' decisions (one that fails goes to the human),
    /// purge, and say when the next pass is due.
    ///
    /// # Errors
    ///
    /// The store's, an event's, or the owner-domain checks'.
    pub async fn step(&self) -> Result<Option<i64>, Failure> {
        self.expire_due(None)?;
        self.owner_domain_pass().await?;
        self.host.end_due().map_err(crate::emit::stored)?;
        let auto = in_tx(&self.host, |tx, _| Ok(knocks::in_states(tx, &["auto"])?))?;
        for row in &auto {
            // One row mustn't stop every pass.
            if let Err(failure) = self.approve_auto(&row.request_id) {
                tracing::warn!(error = %failure.reason, "knock_auto_approve_failed");
                self.to_human(row)?;
            }
        }
        self.host.lapse_sent()?;
        self.purge()?;
        self.next_due()
    }

    /// Fetch the owner files that are due, settle the knocks that waited
    /// for them, and recheck the connections whose domain was fetched
    /// (`_owner_domain_pass`, ADR-007 Decision 3). The rules at a cap are
    /// told once every row is settled; the rules' approvals are carried out
    /// after that.
    ///
    /// # Errors
    ///
    /// The store's, an event's, or the owner-domain checks'.
    pub async fn owner_domain_pass(&self) -> Result<(), Failure> {
        let fetched = self.host.fetch_due(self.host.now()).await?;
        let checking = in_tx(&self.host, |tx, _| {
            Ok(knocks::in_states(tx, &["checking"])?)
        })?;
        let mut capped = Vec::new();
        let mut approved = Vec::new();
        for row in &checking {
            if self.settle(row, &mut capped)? == Some(Settled::Auto) {
                approved.push(row.request_id.clone());
            }
        }
        self.host.tell_capped(&capped).await;
        for request_id in &approved {
            self.host.approve_soon(request_id);
        }
        self.host.recheck_owner_domains(&fetched).await
    }

    /// Decide a knock that waited for its domain's check, once a fresh
    /// fetch is there (`_settle`): the rules decide again, the owner-domain
    /// rule with what the file says. `None` while it still waits; the rules
    /// at a cap go into `capped`.
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    pub fn settle(
        &self,
        row: &KnockRequestRow,
        capped: &mut Vec<(String, &'static str)>,
    ) -> Result<Option<Settled>, Failure> {
        let host = &self.host;
        let request_id = row.request_id.as_str();
        let now = host.now();
        in_tx(host, |tx, batch| {
            let (ruled, check, intro_id) = self.ruled(
                tx,
                (&row.identity, &row.directory, &row.name),
                now,
                capped,
                row.owner_domain.as_deref(),
                (row.ts, request_id),
            )?;
            if let Some(intro_id) = &intro_id {
                knocks::set_intro(tx, request_id, intro_id)?;
            }
            if ruled.pending {
                return Ok(None);
            }
            // The row keeps Python's `str()` of the check (one not made yet
            // is "None"); the event tells it as it is.
            let stored = check.unwrap_or("None");
            if let Some(approval) = &ruled.approval {
                knocks::settle_checked(
                    tx,
                    request_id,
                    "auto",
                    stored,
                    Some(&approval.rule),
                    Some(&approval.anchor),
                    Some(&approval.hash),
                )?;
                return Ok(Some(Settled::Auto));
            }
            // A failed check, one that didn't vouch, or rules changed
            // meanwhile. An open door at its cap still doesn't fill the
            // human's queue.
            if ruled.drop {
                self.decide_in(tx, batch, row, "expired", "knock_rule_cap")?;
                return Ok(Some(Settled::Dropped));
            }
            // The row was read as `checking` in this pass, which alone
            // settles it.
            knocks::settle_checked(tx, request_id, "pending", stored, None, None, None)?;
            self.audit(tx, row, Verdict::HoldForApproval.as_str(), "knock")?;
            let fingerprint = identity_fingerprint(&row.identity)
                .map_err(|_| StorageError::Corrupt("knock_requests.identity".into()))?;
            let data = received(
                request_id,
                (&row.directory, &row.name, &row.identity),
                &fingerprint,
                row.lapses_at,
                (row.owner_domain.as_deref(), check),
            );
            let cause = format!("knock={request_id}/received");
            event(host, tx, batch, "knock_received", &cause, &data)?;
            Ok(Some(Settled::Pending))
        })
    }

    /// The introductions' ledger and the knocks' purges (`_purge`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn purge(&self) -> Result<(), Failure> {
        let now = self.host.retention_now();
        in_tx(&self.host, |tx, _| Ok(introductions::purge(tx, now)?))?;
        self.purge_knocks()
    }

    /// The ledger forgets knocks past `forget_after`, and ended knocks and
    /// decided requests go after a week (`_purge_knocks`). At the
    /// time retention goes by ([`KnockOwnerHost::retention_now`]), so a clock
    /// that is ahead forgets nothing before its time.
    ///
    /// # Errors
    ///
    /// The store's.
    ///
    /// # Panics
    ///
    /// On a lock another thread poisoned.
    pub fn purge_knocks(&self) -> Result<(), Failure> {
        let host = &self.host;
        let now = host.retention_now();
        // A retention that can't be read is never read as none: nothing the
        // configured one would keep goes.
        let Some(retention_days) = host.audit_retention_days() else {
            tracing::info!("knock_purge_skipped");
            return Ok(());
        };
        in_tx(host, |tx, _| {
            ledger::purge(tx, Ledger::Knock, &mut self.ledger.lock().unwrap(), now)?;
            // No window counts a use older than a day (ADR-007 Decision 7).
            trust::purge_uses(tx, now - DAY)?;
            // A restricted tier's, past days.
            budgets::purge(tx, now.div_euclid(DAY))?;
            trust::purge_open_identities(tx, now - DAY)?;
            // An ended connection stays listed for the audit's retention.
            trust::purge_autos(tx, now - retention_days * DAY)?;
            knocks::purge(tx, now - RETENTION_SECS)?;
            knocks::purge_sent(tx, now - RETENTION_SECS)?;
            knockers::purge(tx, now)?;
            table::purge_history(tx, now - owner_domains::HISTORY_RETENTION_SECS)?;
            Ok(())
        })
    }

    /// When the next pass is due (`_next_due`): what waits lapsing, an
    /// owner file due, the introductions' purge, an approval giving up, the
    /// ledger forgetting, a rule's connection ending; `None` for nothing.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn next_due(&self) -> Result<Option<i64>, Failure> {
        let host = &self.host;
        let now = host.now();
        let purged_by = host.retention_now();
        let mut times = in_tx(host, |tx, _| {
            let mut times: Vec<i64> = knocks::in_states(tx, &["pending", "checking"])?
                .iter()
                .map(|r| r.lapses_at)
                .collect();
            times.extend(owner_domains_due(host, tx)?);
            if let Some(purge) = crate::store::introductions::next_purge(tx)? {
                let due = purge + 1;
                // Past by the clock, but not by the time that the purge goes by:
                // nothing tells when the two agree again, so it looks at times.
                let held = due <= now && due > purged_by;
                times.push(if held { now + HELD_BACK_SECS } else { due });
            }
            times.extend(
                knocks::in_states(tx, &["approving"])?
                    .iter()
                    .map(|r| r.ts + GIVE_UP_SECS),
            );
            // The knocker's knocks give up waiting for a Welcome.
            times.extend(
                crate::store::sent::in_states(tx, &["queued", "sent"])?
                    .iter()
                    .map(|k| k.gives_up_at),
            );
            if let Some((_, _, forget_after)) = ledger_rows::ledger_rows(tx, now)?.first() {
                times.push(forget_after + 1);
            }
            Ok::<_, Abort>(times)
        })?;
        times.extend(host.next_end().map_err(crate::emit::stored)?);
        Ok(times.into_iter().min())
    }

    /// Decide a request a human or a rule may still decide, in the caller's
    /// transaction (`_decide`); `false` if it was decided already.
    pub(super) fn decide_in(
        &self,
        tx: &mut dyn Tx,
        batch: &mut Vec<crate::emit::Event>,
        row: &KnockRequestRow,
        status: &str,
        kind: &str,
    ) -> Result<bool, Abort> {
        let host = &self.host;
        let request_id = row.request_id.as_str();
        let decision = knocks::Decision {
            expect: &UNDECIDED,
            ..knocks::Decision::default()
        };
        if !knocks::decide(tx, request_id, status, host.now(), &decision)? {
            return Ok(false);
        }
        self.audit(tx, row, status, "")?;
        let cause = format!("knock={request_id}/{status}");
        let data = obj(vec![("request_id", s(request_id))]);
        event(host, tx, batch, kind, &cause, &data)?;
        Ok(true)
    }
}

/// When the next owner file is due (`owner_domains.next_due`): for each
/// domain a knock waits on, or an owner-domain rule's live connection rests
/// on.
fn owner_domains_due<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
) -> Result<Option<i64>, StorageError> {
    let checking: Vec<Option<String>> = knocks::in_states(tx, &["checking"])?
        .into_iter()
        .map(|r| r.owner_domain)
        .collect();
    let autos: Vec<OpenAuto> = trust::open_autos(tx)?
        .into_iter()
        .map(|c| OpenAuto {
            rule: c.rule,
            owner_domain: c.owner_domain,
        })
        .collect();
    let rules = host.owner_domain_rules(tx)?;
    let waiting = owner_domains::waiting_domains(&checking);
    let connected = owner_domains::connected_domains(&rules, &autos);
    let mut fetched_at = Vec::new();
    for domain in waiting.union(&connected) {
        fetched_at.push((
            domain.clone(),
            table::fetch(tx, domain)?.map(|f| f.fetched_at),
        ));
    }
    Ok(owner_domains::next_due(
        &waiting,
        &connected,
        |d| {
            fetched_at
                .iter()
                .find(|(k, _)| k == d)
                .and_then(|(_, at)| *at)
        },
        host.now(),
    ))
}
