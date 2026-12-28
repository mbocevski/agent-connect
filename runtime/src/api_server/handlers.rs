//! What serves each bound route on the node: the table's handler name,
//! mapped to the node method behind it, as the Python's `ApiServer` maps
//! its `_name` to a method. A handler reads its parameters and body as the
//! Python's does ([`params`](super::params)) and answers the node's JSON or
//! its [`ApiError`].
//!
//! Each group of routes has a module of its own; [`serve`] dispatches to
//! it. A name it doesn't know is not on the node yet, and its route answers
//! `501 not_ported`.

use crate::errors::ApiError;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::BoxFuture;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use super::Watch;
use super::params::Params;
use super::router::{Polls, Streams};

/// A routed request, admitted, with its body read.
pub(super) struct Request<'r> {
    /// Who its token proved.
    pub caller: Caller<'r>,
    /// Its path's and query's parameters.
    pub params: Params<'r>,
    /// Its body, a JSON object.
    pub body: Json,
    /// Its `Accept` header.
    pub accept: &'r str,
    /// Its client leaving and the server stopping, for a route that waits.
    pub watch: &'r Watch,
    /// The long polls waiting per token, which a route that waits joins.
    pub polls: &'r Arc<Polls>,
    /// The event streams open per token and per OS user, which a stream
    /// joins.
    pub streams: &'r Arc<Streams>,
    /// Its `Last-Event-ID` header, if it has one.
    pub last_event_id: Option<&'r str>,
    /// Its peer's OS user, in the separate-OS-user mode.
    pub peer_uid: Option<u32>,
    /// Set by a route whose client left while it waited: it is answered
    /// nothing (`DeliveryPoll.run`'s `None`).
    pub departed: AtomicBool,
}

/// Whether this build binds every route. The browser module that is shipped
/// binds only those that one of its lists opens ([`BROWSER_AGENT`],
/// [`BROWSER_PERSON`]): the others are refused there before they get here, and
/// their code would only make it larger. The harness's module has them all.
///
/// [`BROWSER_AGENT`]: super::routes::BROWSER_AGENT
/// [`BROWSER_PERSON`]: super::routes::BROWSER_PERSON
const ALL_ROUTES: bool = cfg!(any(feature = "native", feature = "testing"));

/// What a route answers: its JSON, or a refusal.
pub(super) type Served<'a> = BoxFuture<'a, Result<Json, ApiError>>;

/// Each group of routes: its module, which exports its handler `NAMES`
/// and its `serve`, and in a test build the `VECTORS` files in testdata
/// that record the Python's answers for its routes. Each group is one line
/// of the list below, sorted, with a blank line between any two and a
/// placeholder for each planned group, so groups landing together each
/// change only their own line.
/// [`serve`] tries each in turn; a name no group serves isn't on the node
/// yet, and its route answers `501 not_ported`.
macro_rules! route_groups {
    ($($group:ident),* $(,)?) => {
        $(mod $group;)*

        /// The bound route `handler`, run on `node` for `req`; `None` for
        /// a name that isn't bound.
        pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static>(
            node: &'a Node<T, M>,
            handler: &str,
            req: &'a Request<'a>,
        ) -> Option<Served<'a>> {
            $(
                if let Some(served) = $group::serve::<T, M, ALL_ROUTES>(node, handler, req) {
                    return Some(served);
                }
            )*
            None
        }

        /// Each group's handler names, by its module.
        pub(super) const GROUPS: &[(&str, &[&str])] = &[$((stringify!($group), $group::NAMES)),*];

        /// Which groups serve `handler` when asked, by name: exactly the
        /// one that lists it, for a bound name, else none. With `ALL` as in
        /// [`ALL_ROUTES`].
        #[cfg(test)]
        fn servers<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
            node: &'a Node<T, M>,
            handler: &str,
            req: &'a Request<'a>,
        ) -> Vec<&'static str> {
            let mut by = Vec::new();
            $(
                if $group::serve::<T, M, ALL>(node, handler, req).is_some() {
                    by.push(stringify!($group));
                }
            )*
            by
        }

        /// Each group's recorded cases in testdata, by its module.
        #[cfg(test)]
        const VECTORS: &[(&str, &[&str])] = &[$((stringify!($group), $group::VECTORS)),*];
    };
}

// Each `// name` slot is filled by its route group's change, with the blank lines kept.
route_groups! {
    approvals,

    connections,

    deliveries,

    groups,

    held,

    invites,

    knocks,

    listings,

    messages,

    reads,

    rules,

    safety,

    sas,

    succession,
}

/// Every handler name the groups serve, sorted.
#[must_use]
pub(super) fn served() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = GROUPS.iter().flat_map(|(_, n)| n.iter().copied()).collect();
    names.sort_unstable();
    names
}

/// A refusal of `status`, `code` and `message`.
fn refuse(status: u16, code: &str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
}

/// A human-only route reached without the human's proof: the router's
/// admission refuses that first, so this answers as it would.
fn human_only() -> ApiError {
    refuse(403, "human_only", "this operation needs the human token")
}

/// An answer that is ready.
fn ready<'a>(answer: Result<Json, ApiError>) -> Served<'a> {
    Box::pin(std::future::ready(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No handler name is listed by two groups, and every name a group
    /// lists is one of the table's: a name listed twice would have one
    /// group's route shadow the other's.
    #[test]
    fn each_name_is_one_groups_and_the_tables() {
        let table: std::collections::BTreeSet<&str> = super::super::routes::table()
            .iter()
            .map(|e| e.handler.as_str())
            .collect();
        let mut seen = std::collections::BTreeMap::new();
        for (group, names) in GROUPS {
            for name in *names {
                assert!(
                    table.contains(name),
                    "{group} lists {name}, which the table hasn't"
                );
                if let Some(other) = seen.insert(*name, *group) {
                    panic!("{name} is listed by {other} and {group}");
                }
            }
        }
    }

    /// Every name of the table is served by exactly the group that lists
    /// it, and a name no group lists by none: no group serves a route it
    /// doesn't list, which [`serve`] trying each in turn would hide. The same
    /// for the browser's module, with the routes of its lists.
    #[tokio::test]
    async fn each_name_is_served_by_the_group_that_lists_it() {
        use super::super::routes::{BROWSER_AGENT, BROWSER_PERSON, table};

        let (_dir, node, _) = crate::node::test_support::node();
        let (watch, polls) = (Watch::detached(), Arc::new(Polls::default()));
        let streams = Arc::new(Streams::default());
        let lister = |name: &str| {
            GROUPS
                .iter()
                .find(|(_, n)| n.contains(&name))
                .map(|(g, _)| *g)
        };
        let open: Vec<_> = BROWSER_AGENT.iter().chain(&BROWSER_PERSON).collect();
        for entry in table() {
            let request = Request {
                caller: Caller::Agent,
                params: Params::new(&[], &[]),
                body: Json::Object(Vec::new()),
                accept: "",
                watch: &watch,
                polls: &polls,
                streams: &streams,
                last_event_id: None,
                peer_uid: None,
                departed: AtomicBool::new(false),
            };
            let by = servers::<_, _, true>(&node, &entry.handler, &request);
            let mut want: Vec<&str> = lister(&entry.handler).into_iter().collect();
            assert_eq!(by, want, "{}", entry.handler);

            // The browser's module: those of its lists, and no other.
            let by = servers::<_, _, false>(&node, &entry.handler, &request);
            if !open.contains(&&(entry.method.as_str(), entry.path.as_str())) {
                want.clear();
            }
            assert_eq!(by, want, "{} in a browser", entry.handler);
        }
    }

    /// Each group's recorded cases reach every name it lists, by the
    /// table, and the route groups' files in testdata are exactly the ones
    /// the groups name: the router's replay of them reads every
    /// `runtime-api-routes-*.json` there.
    #[test]
    fn each_groups_cases_reach_its_names() {
        use super::super::routes::{Found, find};

        let testdata = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
        let mut listed = std::collections::BTreeSet::new();
        for (group, files) in VECTORS {
            let mut reached = std::collections::BTreeSet::new();
            for file in *files {
                assert!(listed.insert((*file).to_owned()), "{file} is named twice");
                let text = std::fs::read_to_string(testdata.join(file)).unwrap();
                let recorded: serde_json::Value = serde_json::from_str(&text).unwrap();
                for case in recorded["cases"].as_array().unwrap() {
                    let method = case["method"].as_str().unwrap();
                    if let Found::Route(entry, _, _) =
                        find(method, case["target"].as_str().unwrap())
                    {
                        reached.insert(entry.handler.as_str());
                    }
                }
            }
            let (_, served) = GROUPS.iter().find(|(g, _)| g == group).unwrap();
            for name in *served {
                assert!(reached.contains(name), "{group}'s cases don't reach {name}");
            }
        }
        let on_disk: std::collections::BTreeSet<String> = std::fs::read_dir(&testdata)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .filter_map(|p| p.file_name()?.to_str().map(str::to_owned))
            .filter(|n| n.starts_with("runtime-api-routes-"))
            .collect();
        assert_eq!(on_disk, listed);
    }

    /// A human-only route reached by the agent or the restricted tier's
    /// agent (the router's admission refuses that first) is refused by its
    /// handler too, `403 human_only`, before the node is asked anything.
    #[tokio::test]
    async fn a_human_only_handler_refuses_any_other_caller() {
        let (_dir, node, _) = crate::node::test_support::node();
        let (watch, polls) = (Watch::detached(), Arc::new(Polls::default()));
        let streams = Arc::new(Streams::default());
        let human_only: Vec<_> = super::super::routes::table()
            .iter()
            .filter(|e| e.human && served().contains(&e.handler.as_str()))
            .collect();
        assert_ne!(human_only.len(), 0, "a human-only route is served");
        for entry in human_only {
            let path: Vec<(String, String)> = entry
                .path
                .split('/')
                .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
                .map(|name| (name.to_owned(), "x".to_owned()))
                .collect();
            for caller in [Caller::Agent, Caller::Restricted] {
                let request = Request {
                    caller,
                    params: Params::new(&path, &[]),
                    body: Json::Object(Vec::new()),
                    accept: "",
                    watch: &watch,
                    polls: &polls,
                    streams: &streams,
                    last_event_id: None,
                    peer_uid: None,
                    departed: AtomicBool::new(false),
                };
                let served = serve(&node, &entry.handler, &request).expect("bound");
                let refused = served.await.expect_err(&entry.handler);
                assert_eq!(
                    (refused.status, refused.code.as_str()),
                    (403, "human_only"),
                    "{}",
                    entry.handler
                );
            }
        }
    }
}
