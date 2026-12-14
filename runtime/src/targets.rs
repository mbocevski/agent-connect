//! Which adapters a group's messages and events go to (`Engine.adapter_names`,
//! `listed_adapters` and `unavailable`; ADR-004, ADR-007 Decision 6).
//!
//! - A group's list is its pinned one, else the config's (`daemon.adapters`).
//! - It goes to the adapters of its list this runtime runs, in the list's
//!   order. A listed adapter it doesn't run is skipped (and warned about,
//!   once). With none of them running, the group is held: nothing, and
//!   [`unavailable`] names what it waits for. It is never sent elsewhere.
//! - Only a list that names nothing means the first adapter registered.
//! - A restricted tier's group goes to the restricted endpoints only, and is
//!   held while none runs; no other group ever goes there.

/// What a held tier group waits for (`RESTRICTED_ENDPOINTS`).
pub const RESTRICTED_ENDPOINTS: &str = "restricted endpoint";

/// An adapter this runtime runs, in the order it was registered.
#[derive(Clone, Copy, Debug)]
pub struct Registered<'a> {
    /// Its name.
    pub name: &'a str,
    /// It is one of the restricted tier's endpoints.
    pub restricted: bool,
}

/// The group's adapter list as written (`listed_adapters`): its pinned one,
/// else the config's.
#[must_use]
pub fn listed(pinned: Option<&[String]>, config: &[String]) -> Vec<String> {
    pinned.unwrap_or(config).to_vec()
}

/// The adapters the group goes to, by name, in order (`adapter_names`), from
/// its list as written and whether it is a restricted tier's group.
#[must_use]
pub fn adapter_names(registered: &[Registered<'_>], listed: &[String], tier: bool) -> Vec<String> {
    let restricted: Vec<&str> = registered
        .iter()
        .filter(|a| a.restricted)
        .map(|a| a.name)
        .collect();
    if tier {
        return restricted.into_iter().map(str::to_owned).collect();
    }
    let runs = |name: &str| registered.iter().any(|a| a.name == name);
    let found: Vec<String> = listed
        .iter()
        .filter(|n| runs(n) && !restricted.contains(&n.as_str()))
        .cloned()
        .collect();
    if !found.is_empty() || !listed.is_empty() {
        return found;
    }
    registered
        .iter()
        .find(|a| !a.restricted)
        .map_or_else(Vec::new, |a| vec![a.name.to_owned()])
}

/// The listed adapters this runtime doesn't run and that aren't restricted
/// endpoints: what [`adapter_names`] skips, to be warned about once each.
#[must_use]
pub fn unregistered(registered: &[Registered<'_>], listed: &[String], tier: bool) -> Vec<String> {
    if tier {
        return Vec::new();
    }
    let mut out: Vec<String> = listed
        .iter()
        .filter(|n| !registered.iter().any(|a| a.name == n.as_str()))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The group's listed adapters when none of them runs, else `None`
/// (`unavailable`). A tier group waits for a restricted endpoint, whatever
/// its list says.
#[must_use]
pub fn unavailable(
    registered: &[Registered<'_>],
    listed: &[String],
    tier: bool,
) -> Option<Vec<String>> {
    if tier {
        return adapter_names(registered, listed, true)
            .is_empty()
            .then(|| vec![RESTRICTED_ENDPOINTS.to_owned()]);
    }
    let runs = |name: &str| registered.iter().any(|a| a.name == name);
    (!listed.is_empty() && !listed.iter().any(|n| runs(n))).then(|| listed.to_vec())
}
