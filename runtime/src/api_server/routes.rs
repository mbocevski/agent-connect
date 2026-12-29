//! The local API's route table (`ROUTE_SPECS`): every route the server
//! serves, who may call it and what it takes and returns, as data in
//! `routes.json`, the one place a route is declared. `docs/api.md` is
//! generated from the same file, and from `errors.json` beside it. A shape's
//! optional value is written `{"$opt": inner}`: no field is named `$opt`.
//!
//! A route's path is matched as the Python matches it: exactly, its
//! `{name}` segments each one or more of `A-Z a-z 0-9 _ : . -`, against the
//! target's path before any `?`, undecoded. Only an origin-form target can
//! match: an absolute-form one, or `*`, matches nothing. A parameter that is
//! `.` or `..` matches nothing either, where the Python's regex takes it.

use std::sync::OnceLock;

use crate::errors::ApiError;
use crate::pyjson::{self, Json};

/// The table.
const TABLE: &str = include_str!("routes.json");

/// A part of a route's path.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    /// Text matched as it is.
    Literal(String),
    /// A `{name}` parameter.
    Param(String),
}

/// One route. Its `Debug` shows where it is served and by what, not its
/// shapes.
#[derive(Clone, PartialEq)]
pub struct Entry {
    /// Its method.
    pub method: String,
    /// Its path, `{name}` segments being parameters.
    pub path: String,
    /// The name of what serves it.
    pub handler: String,
    /// What it does, for `docs/api.md`.
    pub summary: String,
    /// Its body's shape, if it takes one.
    pub request: Json,
    /// Its answer's shape.
    pub response: Json,
    /// Its query parameters, in words.
    pub query: String,
    /// The human's token only.
    pub human: bool,
    /// The restricted tier's agent may call it too.
    pub restricted: bool,
    segments: Vec<Segment>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("handler", &self.handler)
            .finish_non_exhaustive()
    }
}

/// The fields of a route in the table: each one, and no other.
const FIELDS: [&str; 9] = [
    "method",
    "path",
    "handler",
    "summary",
    "request",
    "response",
    "query",
    "human",
    "restricted",
];

/// What serves the routes whose body may hold only the fields their entry
/// lists. On these a misspelt field that was read as absent would act on more
/// than was asked: a whole member and not one instance of it, a whole group
/// and not one sender. The other routes ignore a field they don't know.
pub const EXACT: [&str; 5] = [
    "_create_invite",
    "_remove",
    "_send",
    "_set_safety",
    "_trust_revoke",
];

fn text(v: &Json, key: &str) -> Result<String, String> {
    match v.get(key) {
        Some(Json::String(s)) => Ok(s.clone()),
        _ => Err(format!("{key} isn't a string")),
    }
}

fn flag(v: &Json, key: &str) -> Result<bool, String> {
    match v.get(key) {
        Some(Json::Bool(b)) => Ok(*b),
        _ => Err(format!("{key} isn't true or false")),
    }
}

/// `path`'s literal text and `{name}` parameters.
fn segments(path: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        if open > 0 {
            out.push(Segment::Literal(rest[..open].to_owned()));
        }
        out.push(Segment::Param(rest[open + 1..open + close].to_owned()));
        rest = &rest[open + close + 1..];
    }
    if !rest.is_empty() {
        out.push(Segment::Literal(rest.to_owned()));
    }
    out
}

/// A route of the table. It must have each of [`FIELDS`], of its type, and
/// nothing else: a misspelt `human` read as absent would open the route to
/// the agent.
fn entry(r: &Json) -> Result<Entry, String> {
    let Json::Object(members) = r else {
        return Err("not an object".to_owned());
    };
    if let Some((name, _)) = members.iter().find(|(k, _)| !FIELDS.contains(&k.as_str())) {
        return Err(format!("{name} is no field of a route"));
    }
    if members.len() != FIELDS.len() {
        return Err(format!("not the {} fields of a route", FIELDS.len()));
    }
    let shape = |key: &str| r.get(key).cloned().ok_or(format!("{key} is missing"));
    let path = text(r, "path")?;
    let (human, restricted) = (flag(r, "human")?, flag(r, "restricted")?);
    if human && restricted {
        return Err("human only, and open to the restricted tier's agent".to_owned());
    }
    Ok(Entry {
        method: text(r, "method")?,
        segments: segments(&path),
        path,
        handler: text(r, "handler")?,
        summary: text(r, "summary")?,
        request: shape("request")?,
        response: shape("response")?,
        query: text(r, "query")?,
        human,
        restricted,
    })
}

/// The table, read once.
///
/// # Panics
///
/// If `routes.json` isn't a list of routes: a build that ships one is
/// broken, which the tests catch first.
#[must_use]
pub fn table() -> &'static [Entry] {
    static TABLE_ENTRIES: OnceLock<Vec<Entry>> = OnceLock::new();
    TABLE_ENTRIES.get_or_init(|| {
        let Ok(Json::Array(routes)) = pyjson::loads(TABLE.as_bytes(), 64) else {
            panic!("routes.json isn't a list of routes");
        };
        routes
            .iter()
            .enumerate()
            .map(|(n, r)| entry(r).unwrap_or_else(|why| panic!("routes.json, route {n}: {why}")))
            .collect()
    })
}

/// What the agent's handle opens in a browser (method, path as in the table;
/// ADR-011 §7): what the browser package's functions use, and no more. A
/// route that isn't here is refused there, a new one too.
/// `testdata/runtime-browser-routes.json` has both lists for the package's side.
pub const BROWSER_AGENT: [(&str, &str); 11] = [
    ("GET", "/v0/status"),
    ("GET", "/v0/groups"),
    ("GET", "/v0/groups/{gid}"),
    ("POST", "/v0/groups/{gid}/messages"),
    ("POST", "/v0/groups/{gid}/leave"),
    ("POST", "/v0/invites/inspect"),
    ("POST", "/v0/invites/accept"),
    ("GET", "/v0/events"),
    ("GET", "/v0/deliveries"),
    ("POST", "/v0/deliveries/ack"),
    ("POST", "/v0/deliveries/release"),
];

/// What the human's handle opens in a browser: a comparison of short codes,
/// "same code" and "the codes differ", the answer to an owner who asked
/// everyone to leave, and the person's events
/// ([`crate::emit::BROWSER_EVENTS`]). Each is here because the person needs it
/// and nobody else can do it for them; that a route gives nobody access is
/// required, but isn't enough. It looks at the route and not at the body:
/// what a person may not do there needs a route of its own, never a new field
/// in one of these.
pub const BROWSER_PERSON: [(&str, &str); 10] = [
    ("POST", "/v0/groups/{gid}/members/{identity}/sas"),
    ("GET", "/v0/groups/{gid}/sas/runs/{run}"),
    ("POST", "/v0/groups/{gid}/sas/runs/{run}/peer-started"),
    ("POST", "/v0/groups/{gid}/sas/runs/{run}/labels"),
    ("POST", "/v0/groups/{gid}/sas/runs/{run}/cancel"),
    ("POST", "/v0/groups/{gid}/members/{identity}/verify"),
    ("POST", "/v0/groups/{gid}/sas/mismatch"),
    ("POST", "/v0/groups/{gid}/leave"),
    ("POST", "/v0/groups/{gid}/stay"),
    ("GET", "/v0/events"),
];

fn param_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-')
}

/// How many of a body's unknown fields are compared with the route's own.
const MAX_COMPARED: usize = 16;

/// Whether `sent` reads like `field` misspelled: at most 2 characters added,
/// left out or exchanged, and fewer than half of `field`'s. A name of another
/// length by more than that isn't looked at, however long it is.
fn resembles(sent: &str, field: &str) -> bool {
    let (sent, field) = (sent.as_bytes(), field.as_bytes());
    if sent.len().abs_diff(field.len()) > 2 {
        return false;
    }
    // One row of the edit distance's table at a time.
    let mut row: Vec<usize> = (0..=field.len()).collect();
    for (i, a) in sent.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in field.iter().enumerate() {
            let exchanged = diagonal + usize::from(a != b);
            diagonal = row[j + 1];
            row[j + 1] = exchanged.min(diagonal + 1).min(row[j] + 1);
        }
    }
    let edits = row[field.len()];
    edits <= 2 && edits * 2 < field.len()
}

impl Entry {
    /// The fields its body may hold.
    #[must_use]
    pub fn fields(&self) -> Vec<&str> {
        match &self.request {
            Json::Object(shape) => shape.iter().map(|(k, _)| k.trim_end_matches('?')).collect(),
            _ => Vec::new(),
        }
    }

    /// Whether `body` holds only fields the route knows, where that counts
    /// ([`EXACT`]).
    ///
    /// # Errors
    ///
    /// `400 bad_request` that lists the route's fields and names the one that
    /// an unknown field resembles. It never repeats what was sent: a value
    /// can stand where a field's name belongs, and callers log what a refusal
    /// says.
    pub fn check_fields(&self, body: &Json) -> Result<(), ApiError> {
        let Json::Object(members) = body else {
            return Ok(());
        };
        if !EXACT.contains(&self.handler.as_str()) {
            return Ok(());
        }
        let known = self.fields();
        let sent = |field: &str| members.iter().any(|(k, _)| k == field);
        let mut unknown = members
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !known.contains(k))
            .take(MAX_COMPARED)
            .peekable();
        if unknown.peek().is_none() {
            return Ok(());
        }
        let meant = unknown.find_map(|k| known.iter().find(|f| !sent(f) && resembles(k, f)));
        let takes = known.join(", ");
        let message = match meant {
            Some(field) => {
                format!("unknown field; did you mean \"{field}\"? This route takes: {takes}")
            }
            None => format!("unknown field; this route takes: {takes}"),
        };
        Err(ApiError::new(400, "bad_request", &message))
    }

    /// `path`'s parameters, if it is this route's path.
    #[must_use]
    pub fn matches(&self, path: &str) -> Option<Vec<(String, String)>> {
        let mut rest = path;
        let mut params = Vec::new();
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => rest = rest.strip_prefix(text.as_str())?,
                Segment::Param(name) => {
                    // The regex's class is greedy, and every literal after a
                    // parameter starts outside it (pinned by a test), so a
                    // parameter runs to the first character outside it.
                    let end = rest.find(|c: char| !param_char(c)).unwrap_or(rest.len());
                    let value = &rest[..end];
                    // "." and ".." are in the class, but no id is either:
                    // refused, so no handler can ever be handed a path step.
                    if value.is_empty() || value == "." || value == ".." {
                        return None;
                    }
                    params.push((name.clone(), value.to_owned()));
                    rest = &rest[value.len()..];
                }
            }
        }
        rest.is_empty().then_some(params)
    }
}

/// Where a request goes: its route and parameters, or why nowhere.
#[derive(Debug, PartialEq)]
pub enum Found {
    /// The route, its path's parameters and the query's.
    Route(&'static Entry, Vec<(String, String)>, Vec<(String, String)>),
    /// A route has this path but not this method: 405.
    WrongMethod,
    /// No route has this path: 404.
    Nowhere,
}

/// The query's parameters as the Python splits them: on `&`, each on its
/// first `=`, undecoded.
#[must_use]
pub fn query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

/// The route for `method` and `target` (`_route`'s matching).
#[must_use]
pub fn find(method: &str, target: &str) -> Found {
    let (path, query_text) = target.split_once('?').unwrap_or((target, ""));
    let mut allowed = false;
    for entry in table() {
        let Some(params) = entry.matches(path) else {
            continue;
        };
        allowed = true;
        if entry.method == method {
            return Found::Route(entry, params, query(query_text));
        }
    }
    if allowed {
        Found::WrongMethod
    } else {
        Found::Nowhere
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_every_route_the_python_serves() {
        let t = table();
        assert_eq!(t.len(), 74);
        assert_eq!(
            (t[0].method.as_str(), t[0].path.as_str()),
            ("GET", "/v0/status")
        );
        assert!(t.iter().all(|e| e.path.starts_with("/v0/")));
    }

    /// The lists that the browser package reads are the ones the handles go
    /// by, each entry is a route, and none of the agent's is the human's.
    #[test]
    fn the_browsers_lists_are_the_files() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/runtime-browser-routes.json"
        ))
        .unwrap();
        let named = |list: &[(&str, &str)]| -> Vec<String> {
            list.iter().map(|(m, p)| format!("{m} {p}")).collect()
        };
        assert_eq!(
            file,
            serde_json::json!({"agent": named(&BROWSER_AGENT), "person": named(&BROWSER_PERSON)})
        );
        let route = |(m, p): &(&str, &str)| {
            table()
                .iter()
                .find(|e| (e.method.as_str(), e.path.as_str()) == (*m, *p))
                .unwrap_or_else(|| panic!("{m} {p} is no route"))
        };
        assert!(BROWSER_AGENT.iter().all(|r| !route(r).human));
        for r in &BROWSER_PERSON {
            route(r);
        }
    }

    #[test]
    fn a_path_is_matched_exactly_and_only_origin_form() {
        let found = find("GET", "/v0/status");
        assert!(matches!(found, Found::Route(e, _, _) if e.path == "/v0/status"));
        assert_eq!(find("POST", "/v0/status"), Found::WrongMethod);
        for target in [
            "/v0/statuses",
            "/v0/status/",
            "http://evil/v0/status",
            "*",
            "/v0//status",
            "/v0/%73tatus",
            "",
        ] {
            assert_eq!(find("GET", target), Found::Nowhere, "{target}");
        }
    }

    #[test]
    fn a_parameter_holds_only_its_characters() {
        let groups = table()
            .iter()
            .find(|e| e.segments.len() > 2 && matches!(e.segments[1], Segment::Param(_)))
            .expect("a route with a parameter");
        let open = groups.path.find('{').unwrap();
        let close = groups.path.find('}').unwrap();
        let path = groups
            .path
            .replacen(&groups.path[open..=close], "a.B-c_9:z", 1);
        let params = groups.matches(&path).expect("matches");
        assert_eq!(params[0].1, "a.B-c_9:z");
        for bad in ["a%2Fb", "a b", "", "a/b", "\u{e9}"] {
            let path = groups.path.replacen(
                &groups.path[groups.path.find('{').unwrap()..=groups.path.find('}').unwrap()],
                bad,
                1,
            );
            assert_eq!(groups.matches(&path), None, "{bad:?}");
        }
    }

    #[test]
    fn the_query_is_split_as_the_python_splits_it() {
        assert_eq!(
            query("a=1&b&&c=x=y&a=2"),
            [
                ("a".into(), "1".into()),
                ("b".into(), String::new()),
                ("c".into(), "x=y".into()),
                ("a".into(), "2".into()),
            ]
        );
    }

    /// Matching a parameter up to the first character outside its class is
    /// the Python's regex only while no literal after a parameter starts
    /// with one of its characters, which would let the regex backtrack.
    #[test]
    fn every_literal_after_a_parameter_starts_outside_its_class() {
        for entry in table() {
            for pair in entry.segments.windows(2) {
                if let [Segment::Param(_), Segment::Literal(next)] = pair {
                    assert!(!next.starts_with(param_char), "{}", entry.path);
                }
            }
        }
    }

    /// No path reaches two routes of one method: a route's own path, with
    /// each parameter filled by any literal segment of the table, matches
    /// no other route of its method, so the table's order never decides.
    #[test]
    fn no_path_reaches_two_routes_of_one_method() {
        let t = table();
        let literals: Vec<&str> = t
            .iter()
            .flat_map(|e| e.path.split('/'))
            .filter(|s| !s.is_empty() && !s.contains('{'))
            .chain(["x1"])
            .collect();
        for a in t {
            let mut paths = vec![String::new()];
            for seg in a.path.split('/').skip(1) {
                let fills: Vec<&str> = if seg.contains('{') {
                    literals.clone()
                } else {
                    vec![seg]
                };
                paths = paths
                    .iter()
                    .flat_map(|p| fills.iter().map(move |f| format!("{p}/{f}")))
                    .collect();
            }
            for path in &paths {
                let both: Vec<_> = t
                    .iter()
                    .filter(|b| b.method == a.method && b.matches(path).is_some())
                    .map(|b| b.path.as_str())
                    .collect();
                assert_eq!(both.len(), 1, "{} {path}: {both:?}", a.method);
            }
        }
    }

    /// A route's `Debug` shows where it is served and by what, never its
    /// shapes.
    #[test]
    fn a_routes_debug_shows_no_shapes() {
        let entry = table()
            .iter()
            .find(|e| e.request != Json::Null)
            .expect("a route with a body");
        let shown = format!("{entry:?}");
        assert!(
            shown.contains(&entry.path) && shown.contains(&entry.handler),
            "{shown}"
        );
        assert!(
            !shown.contains("request") && !shown.contains("response"),
            "{shown}"
        );
    }

    /// A field is misspelled by at most 2 characters and fewer than half of
    /// it; a very long name is told apart by its length.
    #[test]
    fn a_misspelled_field_resembles_the_one_it_is_near() {
        for (sent, field) in [
            ("instance", "instances"),
            ("tlt_secs", "ttl_secs"),
            ("sendr", "sender"),
            ("Sender", "sender"),
            ("txt", "text"),
        ] {
            assert!(resembles(sent, field), "{sent} {field}");
        }
        let long = "instances".repeat(100_000);
        for (sent, field) in [
            ("", "to"),
            ("too", "to"),
            ("xt", "text"),
            ("insta", "instances"),
            ("bstcnaes", "instances"),
            (long.as_str(), "instances"),
        ] {
            assert!(!resembles(sent, field), "{} {field}", sent.len());
        }
    }

    /// A path's parts as the table writes them, and what a path the table
    /// never holds reads as: an unclosed `{` ends the parameters, and a
    /// path may start with one.
    #[test]
    fn a_paths_parts_are_its_literals_and_parameters() {
        assert_eq!(
            segments("{a}/b"),
            [Segment::Param("a".into()), Segment::Literal("/b".into())]
        );
        assert_eq!(segments("/x/{y"), [Segment::Literal("/x/{y".into())]);
    }

    /// A route that isn't written out in full, or has a field of another
    /// name or type, is refused: none is read as open to the agent by
    /// default.
    #[test]
    fn a_route_not_written_out_in_full_is_refused() {
        let good = |human: &str, more: &str| {
            format!(
                r#"{{"method": "GET", "path": "/v0/x", "handler": "_x", "summary": "X.",
                "request": null, "response": null, "query": "", {human}
                "restricted": false{more}}}"#
            )
        };
        let read = |text: &str| entry(&pyjson::loads(text.as_bytes(), 8).expect("JSON"));
        assert!(read(&good(r#""human": true,"#, "")).expect("a route").human);
        for (human, more, why) in [
            ("", "", "not the 9 fields of a route"),
            (r#""humans": true,"#, "", "humans is no field of a route"),
            (
                r#""human": true,"#,
                r#", "x": 1"#,
                "x is no field of a route",
            ),
            (r#""human": "yes","#, "", "human isn't true or false"),
            (r#""human": null,"#, "", "human isn't true or false"),
        ] {
            assert_eq!(read(&good(human, more)).unwrap_err(), why);
        }
        let both = good(r#""human": true,"#, "")
            .replace(r#""restricted": false"#, r#""restricted": true"#);
        assert!(read(&both).unwrap_err().starts_with("human only, and open"));
        let number = good(r#""human": true,"#, "").replace(r#""GET""#, "1");
        assert_eq!(read(&number).unwrap_err(), "method isn't a string");
        assert_eq!(read("[]").unwrap_err(), "not an object");
    }
}
