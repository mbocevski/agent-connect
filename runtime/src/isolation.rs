//! The separate-OS-user mode's gate (`agentconnect.isolation`, ADR-005
//! Decision 4, `docs/isolation.md`): the runtime under a user of its own,
//! agents under others.
//!
//! [`PeerGate`] is the [`Gate`] the local API's server asks with the mode
//! on: it admits a connection by its peer's user, as the kernel reports it
//! (the main socket the runtime's own user, the agent users and the human
//! users; the restricted tier's socket only the tier's users), says which
//! tokens that peer may use, and opens each socket to its group, copying
//! the agent-scope files beside it. With the mode off the host uses
//! [`OpenGate`]; [`gate`] picks one.
//!
//! [`PeerGate::from_config`] refuses a setup that isn't safe, with the
//! Python's messages: the config's own parts ([`check_config`]), the data
//! directory private to the runtime's user ([`check_data_dir`]), and the
//! agent directory, and the restricted one, its and its group's only
//! ([`check_agent_dir`]), each with every directory above it owned by the
//! runtime's user or root and writable by its owner only
//! ([`check_parents`], links followed as the kernel follows them).
//!
//! Users and groups are given by name or number; a name is looked up
//! through the system's name services ([`SystemAccounts`]: `getpwnam_r`,
//! `getgrnam_r`), as Python's `pwd` and `grp` look it up.
//!
//! The log names a refused peer by its uid and pid only.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::Metadata;
use std::io::{self, Write as _};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::api_server::gate::{Admitted, Gate, OpenGate, PeerCred};
use crate::api_server::socket::MAX_SOCKET_PATH;
use crate::config::{Config, py_repr};
use crate::leftovers;

/// Files in the data directory that must stay private to the runtime's
/// user (`PRIVATE_FILES`).
pub const PRIVATE_FILES: [&str; 5] = [
    "api-token",
    "human-token",
    "webhook-secret",
    "restricted-token",
    "restricted-webhook-secret",
];

/// The agent-scope files copied into the agent directory, never the
/// human's token (`AGENT_FILES`).
pub const AGENT_FILES: [&str; 2] = ["api-token", "webhook-secret"];

/// What the restricted tier's agent reads from its own directory
/// (`RESTRICTED_FILES`).
pub const RESTRICTED_FILES: [&str; 2] = ["restricted-token", "restricted-webhook-secret"];

/// A published socket's mode (`SOCKET_MODE`).
pub const SOCKET_MODE: u32 = 0o660;

/// A copied file's mode (`AGENT_FILE_MODE`).
pub const AGENT_FILE_MODE: u32 = 0o640;

/// A created agent directory's mode (`AGENT_DIR_MODE`).
pub const AGENT_DIR_MODE: u32 = 0o750;

/// The restricted tier's socket, in its directory (`api.RESTRICTED_SOCKET`).
pub const RESTRICTED_SOCKET: &str = "agentconnect.sock";

/// The most links one check follows, as the kernel's limit on one lookup
/// (`_MAX_LINKS`).
pub const MAX_LINKS: usize = 40;

/// The sticky bit.
const STICKY: u32 = 0o1000;

/// The separate-OS-user mode can't start safely with this setup
/// (`IsolationError`), with the Python's message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct IsolationError(pub String);

type Result<T> = std::result::Result<T, IsolationError>;

fn refuse<T>(msg: impl Into<String>) -> Result<T> {
    Err(IsolationError(msg.into()))
}

/// An error's text as the Python's `strerror` gives it.
fn strerror(e: &io::Error) -> String {
    let text = e.to_string();
    match (e.raw_os_error(), text.rfind(" (os error ")) {
        (Some(_), Some(at)) => text[..at].to_owned(),
        _ => text,
    }
}

/// A path as the Python's `Path` spells it: no doubled or trailing
/// separators, no `.` parts.
fn shown(path: &Path) -> String {
    path.components().collect::<PathBuf>().display().to_string()
}

/// The effective user's id, the runtime's user.
#[must_use]
pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

// -- users and groups ----------------------------------------------------------------

/// Where user and group names are looked up.
pub trait Accounts {
    /// The user called `name`.
    fn uid(&self, name: &str) -> Option<u32>;
    /// The group called `name`.
    fn gid(&self, name: &str) -> Option<u32>;
}

/// The system's name services (NSS where there is one): `getpwnam_r` and
/// `getgrnam_r`. A lookup that fails for any reason finds nothing, so the
/// name is refused as unknown: Python's `pwd.getpwnam` raises `KeyError`
/// for every failure but running out of memory, and so does `grp`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemAccounts;

impl Accounts for SystemAccounts {
    fn uid(&self, name: &str) -> Option<u32> {
        let user = nix::unistd::User::from_name(name).ok().flatten()?;
        Some(user.uid.as_raw())
    }

    fn gid(&self, name: &str) -> Option<u32> {
        let group = nix::unistd::Group::from_name(name).ok().flatten()?;
        Some(group.gid.as_raw())
    }
}

/// `text` as a number if it is written in decimal digits, otherwise as
/// `lookup` finds the name.
fn id_of(text: &str, lookup: impl FnOnce(&str) -> Option<u32>) -> Option<u32> {
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        lookup(text)
    }
}

/// A user name or a decimal uid as a uid (`resolve_uid`).
///
/// # Errors
///
/// No such user.
pub fn resolve_uid(accounts: &dyn Accounts, user: &str) -> Result<u32> {
    id_of(user, |name| accounts.uid(name))
        .ok_or_else(|| IsolationError(format!("isolation: no such user {}", py_repr(user))))
}

/// A group name or a decimal gid as a gid (`resolve_gid`).
///
/// # Errors
///
/// No such group.
pub fn resolve_gid(accounts: &dyn Accounts, group: &str) -> Result<u32> {
    id_of(group, |name| accounts.gid(name))
        .ok_or_else(|| IsolationError(format!("isolation: no such group {}", py_repr(group))))
}

fn resolve_all(accounts: &dyn Accounts, users: &[String]) -> Result<BTreeSet<u32>> {
    users.iter().map(|u| resolve_uid(accounts, u)).collect()
}

/// Who may serve a receiver the runtime delivers to on a Unix socket: its
/// own user, or with the mode on the agent users (`receiver_uids`).
///
/// # Errors
///
/// An agent user that doesn't exist.
pub fn receiver_uids(cfg: &Config, euid: u32, accounts: &dyn Accounts) -> Result<BTreeSet<u32>> {
    if !cfg.isolation {
        return Ok(BTreeSet::from([euid]));
    }
    resolve_all(accounts, &cfg.isolation_agent_users)
}

/// Who may serve the restricted tier's receivers: the runtime's own user
/// outside the mode, only the tier's users in it
/// (`restricted_receiver_uids`).
///
/// # Errors
///
/// A restricted user that doesn't exist.
pub fn restricted_receiver_uids(
    cfg: &Config,
    euid: u32,
    accounts: &dyn Accounts,
) -> Result<BTreeSet<u32>> {
    if !cfg.isolation {
        return Ok(BTreeSet::from([euid]));
    }
    resolve_all(accounts, &cfg.isolation_restricted_users)
}

/// Who may connect to the A2A facade's Unix socket: the runtime's own
/// user, and with the mode on the agent users too (`facade_uids`).
///
/// # Errors
///
/// An agent user that doesn't exist.
pub fn facade_uids(cfg: &Config, euid: u32, accounts: &dyn Accounts) -> Result<BTreeSet<u32>> {
    let mut uids = receiver_uids(cfg, euid, accounts)?;
    uids.insert(euid);
    Ok(uids)
}

// -- the file-system checks ----------------------------------------------------------

/// `path`'s own metadata; `None` if it is missing (`_lstat`).
fn lstat(path: &Path) -> Result<Option<Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(st) => Ok(Some(st)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        // A link loop or a directory we may not search: a clean refusal.
        Err(e) => refuse(format!("cannot check {}: {}", shown(path), strerror(&e))),
    }
}

/// `path`, if it exists, is a real directory (or a regular file) owned by
/// `euid` with no group or other bits (`check_private`).
///
/// # Errors
///
/// What isn't so.
pub fn check_private(path: &Path, euid: u32, directory: bool) -> Result<()> {
    let Some(st) = lstat(path)? else {
        return Ok(());
    };
    let kind_ok = if directory {
        st.file_type().is_dir()
    } else {
        st.file_type().is_file()
    };
    let shown = shown(path);
    if !kind_ok {
        let kind = if directory {
            "directory"
        } else {
            "regular file"
        };
        return refuse(format!("{shown} must be a {kind}, not a link"));
    }
    if st.uid() != euid || st.mode() & 0o077 != 0 {
        let want = if directory { "0700" } else { "0600" };
        return refuse(format!(
            "{shown} must be owned by the daemon's user (UID {euid}) with mode {want}"
        ));
    }
    Ok(())
}

/// The data directory and its secret files are private to the runtime's
/// user, and so is every directory above it; a missing one is fine
/// (`check_data_dir`).
///
/// # Errors
///
/// What isn't so.
pub fn check_data_dir(data_dir: &Path, euid: u32) -> Result<()> {
    check_private(data_dir, euid, true)?;
    check_parents(data_dir, euid, true)?;
    for name in PRIVATE_FILES {
        check_private(&data_dir.join(name), euid, false)?;
    }
    Ok(())
}

/// Create `dir` 0700, then give it to `gid` and widen it to 0750.
fn create_agent_dir(dir: &Path, gid: u32) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    std::os::unix::fs::chown(dir, None, Some(gid))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(AGENT_DIR_MODE))
}

/// The agent directory exists (created if its parent allows), is owned by
/// the runtime's user and `gid`, and gives others nothing
/// (`check_agent_dir`).
///
/// # Errors
///
/// What isn't so, or why it couldn't be created.
pub fn check_agent_dir(agent_dir: &Path, euid: u32, gid: u32) -> Result<()> {
    let shown = shown(agent_dir);
    let st = if let Some(st) = lstat(agent_dir)? {
        st
    } else {
        if let Err(e) = create_agent_dir(agent_dir, gid) {
            return refuse(format!(
                "cannot create {shown}: {}; create it (see docs/isolation.md)",
                strerror(&e)
            ));
        }
        std::fs::symlink_metadata(agent_dir)
            .map_err(|e| IsolationError(format!("cannot check {shown}: {}", strerror(&e))))?
    };
    if !st.file_type().is_dir() {
        return refuse(format!("{shown} must be a directory, not a link"));
    }
    if st.uid() != euid || st.gid() != gid {
        return refuse(format!("{shown} must be owned by UID {euid} and GID {gid}"));
    }
    if st.mode() & 0o027 != 0 || st.mode() & 0o010 == 0 {
        // Group write would let an agent user replace the socket.
        return refuse(format!(
            "{shown} must have mode 0750 or 0710 (the group may enter, not write; others nothing)"
        ));
    }
    check_parents(agent_dir, euid, false)
}

/// Every directory that holds a component of `path`, on the path as given
/// and along each link's target, belongs to `euid` or root, and only its
/// owner can change entries in it: no group or other write unless it is
/// sticky (`check_parents`). With `missing_ok` the walk stops at the first
/// missing component.
///
/// # Errors
///
/// The first directory that isn't so.
pub fn check_parents(path: &Path, euid: u32, missing_ok: bool) -> Result<()> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let at = if parent.is_absolute() {
        parent.to_owned()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(parent),
            Err(e) => return refuse(above(path, &e)),
        }
    };
    let mut links = 0;
    walk(&at, euid, path, &mut links, missing_ok).map(|_| ())
}

fn above(path: &Path, e: &io::Error) -> String {
    format!(
        "cannot check the directories above {}: {}",
        shown(path),
        strerror(e)
    )
}

/// Look up `at` one component at a time with lstat, as the kernel does,
/// checking each directory it passes through; links followed the same
/// way. The directory reached, or `None` when a component is missing and
/// `missing_ok` (`_walk`).
fn walk(
    at: &Path,
    euid: u32,
    path: &Path,
    links: &mut usize,
    missing_ok: bool,
) -> Result<Option<PathBuf>> {
    let mut real = PathBuf::from("/");
    check_holder(&real, euid, path)?;
    for part in at.components() {
        let name = match part {
            Component::Normal(name) => name,
            Component::ParentDir => {
                if let Some(up) = real.parent() {
                    real = up.to_owned();
                }
                continue;
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
        };
        let entry = real.join(name);
        let Some(st) = lstat(&entry)? else {
            if missing_ok {
                return Ok(None);
            }
            return refuse(format!("{} is missing", entry.display()));
        };
        if st.file_type().is_symlink() {
            *links += 1;
            if *links > MAX_LINKS {
                return refuse(format!("too many links above {}", shown(path)));
            }
            let target = std::fs::read_link(&entry).map_err(|e| IsolationError(above(path, &e)))?;
            match walk(&real.join(target), euid, path, links, missing_ok)? {
                Some(target) => real = target,
                None => return Ok(None),
            }
        } else {
            real = entry;
            check_holder(&real, euid, path)?;
        }
    }
    Ok(Some(real))
}

/// `dir` belongs to `euid` or root and only its owner can change entries
/// in it, unless it is sticky (`_check_holder`).
fn check_holder(dir: &Path, euid: u32, path: &Path) -> Result<()> {
    let shown_dir = dir.display();
    let Some(st) = lstat(dir)? else {
        return refuse(format!("{shown_dir} is missing"));
    };
    if st.uid() != euid && st.uid() != 0 {
        return refuse(format!(
            "{shown_dir} must be owned by UID {euid} or root, as every directory above {}",
            shown(path)
        ));
    }
    if st.mode() & 0o022 != 0 && st.mode() & STICKY == 0 {
        return refuse(format!(
            "{shown_dir} must be writable by its owner only (or sticky), as every directory above {}",
            shown(path)
        ));
    }
    Ok(())
}

/// One part of a path still to resolve, or the mark that a link's target
/// has been (`realpath`'s `None`).
enum Part {
    Name(Vec<u8>),
    Resolved(Vec<u8>),
}

fn parts_of(bytes: &[u8]) -> impl Iterator<Item = Part> + '_ {
    bytes
        .split(|b| *b == b'/')
        .rev()
        .map(|p| Part::Name(p.to_vec()))
}

/// `path` as `os.path.realpath` gives it (`Path.resolve()`): links
/// resolved as far as the path exists, the rest taken as it is spelled, a
/// link loop left unresolved.
fn realpath(path: &Path) -> io::Result<PathBuf> {
    let bytes = path.as_os_str().as_bytes();
    let mut real: Vec<u8> = if bytes.starts_with(b"/") {
        b"/".to_vec()
    } else {
        std::env::current_dir()?.into_os_string().into_vec()
    };
    let mut rest: Vec<Part> = parts_of(bytes).collect();
    let mut seen: HashMap<Vec<u8>, Option<Vec<u8>>> = HashMap::new();
    while let Some(part) = rest.pop() {
        let name = match part {
            Part::Resolved(link) => {
                seen.insert(link, Some(real.clone()));
                continue;
            }
            Part::Name(name) => name,
        };
        if name.is_empty() || name == b"." {
            continue;
        }
        if name == b".." {
            let cut = real.iter().rposition(|b| *b == b'/').unwrap_or(0);
            real.truncate(cut.max(1));
            continue;
        }
        let mut next = real.clone();
        if next != b"/" {
            next.push(b'/');
        }
        next.extend_from_slice(&name);
        let next_path = PathBuf::from(OsString::from_vec(next.clone()));
        let is_link =
            std::fs::symlink_metadata(&next_path).is_ok_and(|st| st.file_type().is_symlink());
        if !is_link {
            real = next;
            continue;
        }
        if let Some(known) = seen.get(&next) {
            // Resolved before; or not yet, a loop.
            real = known.clone().unwrap_or(next);
            continue;
        }
        let Ok(target) = std::fs::read_link(&next_path) else {
            real = next;
            continue;
        };
        let target = target.into_os_string().into_vec();
        if target.starts_with(b"/") {
            real = b"/".to_vec();
        }
        seen.insert(next.clone(), None);
        rest.push(Part::Resolved(next));
        rest.extend(parts_of(&target));
    }
    Ok(PathBuf::from(OsString::from_vec(real)))
}

/// `a` and `b` as `Path.resolve()` gives them, for the checks' messages.
fn resolved(path: &Path) -> Result<PathBuf> {
    let spelled: PathBuf = path.components().collect();
    realpath(&spelled)
        .or_else(|e| refuse(format!("cannot check {}: {}", shown(path), strerror(&e))))
}

/// Whether `a` and `b`, resolved, are one directory or one holds the other
/// (`_inside`).
///
/// # Errors
///
/// A relative path with no current directory to take it from.
pub fn inside(a: &Path, b: &Path) -> Result<bool> {
    let (a, b) = (resolved(a)?, resolved(b)?);
    Ok(a.starts_with(&b) || b.starts_with(&a))
}

// -- the config ----------------------------------------------------------------------

/// The restricted tier's users are their own, and its directory apart from
/// the agents' (`_check_restricted`).
fn check_restricted(
    cfg: &Config,
    euid: u32,
    agent_uids: &BTreeSet<u32>,
    human_uids: &BTreeSet<u32>,
    restricted: &BTreeSet<u32>,
) -> Result<()> {
    if !restricted.is_disjoint(agent_uids) {
        return refuse("isolation: a restricted user can't also be an agent user");
    }
    if !restricted.is_disjoint(human_uids) {
        return refuse("isolation: a restricted user can't also be a human user");
    }
    if restricted.contains(&euid) {
        return refuse("isolation: the daemon's own user can't be a restricted user");
    }
    if !restricted.is_empty() {
        let r = &cfg.isolation_restricted_dir;
        if r.is_symlink() {
            return refuse(format!(
                "isolation: restricted_dir must be a directory, not a link ({})",
                shown(r)
            ));
        }
        if inside(&cfg.isolation_agent_dir, r)? {
            return refuse("isolation: restricted_dir must be apart from agent_dir");
        }
    }
    Ok(())
}

/// The parts of the setup that don't need the file system
/// (`check_config`).
///
/// # Errors
///
/// The first that isn't safe.
pub fn check_config(
    cfg: &Config,
    euid: u32,
    agent_uids: &BTreeSet<u32>,
    human_uids: &BTreeSet<u32>,
    restricted_uids: &BTreeSet<u32>,
) -> Result<()> {
    check_restricted(cfg, euid, agent_uids, human_uids, restricted_uids)?;
    if euid == 0 {
        return refuse("isolation: don't run the daemon as root; run it as its own user");
    }
    if cfg.api_tcp_port != 0 {
        return refuse("isolation needs the Unix socket: a TCP peer's user can't be checked");
    }
    // Deliveries go to the agents' receivers only over sockets whose
    // server's user is checked.
    if cfg.webhook_url.is_some() && cfg.webhook_socket.is_none() {
        return refuse(
            "isolation needs webhook.callback_socket: a TCP receiver's user can't be checked",
        );
    }
    if cfg.a2a_local_agent_url.is_some() && cfg.a2a_local_agent_socket.is_none() {
        return refuse(
            "isolation needs a2a.local_agent_socket: a TCP agent's user can't be checked",
        );
    }
    if cfg.a2a_facade_port != 0 {
        return refuse("isolation needs a2a.facade_socket: a TCP client's user can't be checked");
    }
    if let Some(facade) = &cfg.a2a_facade_socket
        && facade.parent() != Some(cfg.isolation_agent_dir.as_path())
    {
        return refuse("isolation: a2a.facade_socket must be in isolation.agent_dir");
    }
    if (cfg.webhook_socket.is_some() || cfg.a2a_local_agent_socket.is_some())
        && agent_uids.is_empty()
    {
        return refuse("isolation: a receiver socket is set but isolation.agent_users is empty");
    }
    if !agent_uids.is_disjoint(human_uids) {
        return refuse("isolation: a user can't be both an agent user and a human user");
    }
    if agent_uids.contains(&euid) {
        return refuse("isolation: the daemon's own user can't be an agent user");
    }
    let socket: PathBuf = cfg.socket_path().components().collect();
    if socket.as_os_str().len() > MAX_SOCKET_PATH {
        return refuse(format!(
            "isolation: the socket path {} is longer than {MAX_SOCKET_PATH} bytes, the most a \
             Unix socket path can be; use a shorter isolation.agent_dir",
            shown(&socket)
        ));
    }
    if socket.parent() != Some(cfg.isolation_agent_dir.as_path()) {
        return refuse("isolation: api.socket must be in isolation.agent_dir");
    }
    if inside(&cfg.isolation_agent_dir, &cfg.data_dir)? {
        return refuse("isolation: agent_dir and data_dir must not contain each other");
    }
    Ok(())
}

// -- publishing ----------------------------------------------------------------------

/// Atomically replace `path` with `data`, mode 0640, group `gid`; the
/// temporary file is created 0600 and widened only after the chown
/// (`_write_shared`).
fn write_shared(path: &Path, data: &[u8], gid: u32) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let (tmp, mut file) = loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.{}-{n}.tmp", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
        {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    };
    let written = (|| {
        std::os::unix::fs::fchown(&file, None, Some(gid))?;
        file.set_permissions(std::fs::Permissions::from_mode(AGENT_FILE_MODE))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Open `socket` to `gid`, then copy each of `names` from `from` into `to`
/// for that group; a file that isn't there is skipped. First, the temporary
/// files a crash left of such copies ([`write_shared`]) go from `to`: only
/// the runtime's user can write there ([`check_agent_dir`]), and it holds the
/// data directory's lock.
fn open_to(socket: &Path, gid: u32, from: &Path, to: &Path, names: &[&str]) -> io::Result<()> {
    // The group first, then the wider mode.
    std::os::unix::fs::chown(socket, None, Some(gid))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    let ours = |file: &str| {
        leftovers::parts(file)
            .is_some_and(|(name, run)| names.contains(&name) && leftovers::is_numbered(run))
    };
    leftovers::remove(to, ours, |e| {
        tracing::warn!(error = ?e.kind(), "agent_leftovers_not_removed");
    });
    for name in names {
        let copied = std::fs::read(from.join(name))
            .map(Zeroizing::new)
            .and_then(|data| write_shared(&to.join(name), &data, gid));
        match copied {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

// -- the gate ------------------------------------------------------------------------

/// The users a [`PeerGate`] knows.
#[derive(Clone, Debug, Default)]
pub struct Users {
    /// The runtime's own.
    pub runtime: u32,
    /// The agents' (`isolation.agent_users`).
    pub agents: BTreeSet<u32>,
    /// The humans' (`isolation.human_users`).
    pub humans: BTreeSet<u32>,
    /// The restricted tier's (`isolation.restricted_users`).
    pub restricted: BTreeSet<u32>,
}

/// Where a [`PeerGate`] publishes.
#[derive(Clone, Debug)]
pub struct Dirs {
    /// The agents' group.
    pub gid: u32,
    /// The data directory.
    pub data_dir: PathBuf,
    /// The agent directory.
    pub agent_dir: PathBuf,
    /// The restricted tier's directory and group, if there is a tier.
    pub restricted: Option<(PathBuf, u32)>,
}

/// The local API's peer checks with the separate-OS-user mode on
/// (`PeerGate(enabled=True)`).
#[derive(Clone, Debug)]
pub struct PeerGate {
    runtime_uid: u32,
    dirs: Dirs,
    /// The runtime's own user and the humans.
    human: BTreeSet<u32>,
    /// Who the main socket admits.
    allowed: BTreeSet<u32>,
    /// The tier's users: only on the restricted socket, never the other.
    restricted: BTreeSet<u32>,
    config_locked: bool,
}

impl PeerGate {
    /// The gate for `users`, publishing to `dirs`, as it is with no checks.
    #[must_use]
    pub fn new(users: Users, dirs: Dirs) -> Self {
        let mut human = users.humans;
        human.insert(users.runtime);
        let allowed = human.union(&users.agents).copied().collect();
        Self {
            runtime_uid: users.runtime,
            dirs,
            human,
            allowed,
            restricted: users.restricted,
            config_locked: false,
        }
    }

    /// The gate for `cfg` with the runtime running as `euid`, names looked
    /// up in `accounts`; `None` with the mode off. First checks the setup
    /// (`PeerGate.from_config`).
    ///
    /// # Errors
    ///
    /// [`IsolationError`] for anything unsafe, with the Python's message.
    pub fn from_config(cfg: &Config, euid: u32, accounts: &dyn Accounts) -> Result<Option<Self>> {
        if !cfg.isolation {
            return Ok(None);
        }
        let agents = resolve_all(accounts, &cfg.isolation_agent_users)?;
        let humans = resolve_all(accounts, &cfg.isolation_human_users)?;
        let restricted = resolve_all(accounts, &cfg.isolation_restricted_users)?;
        let gid = resolve_gid(accounts, &cfg.isolation_group)?;
        check_config(cfg, euid, &agents, &humans, &restricted)?;
        check_data_dir(&cfg.data_dir, euid)?;
        check_agent_dir(&cfg.isolation_agent_dir, euid, gid)?;
        let tier = if restricted.is_empty() {
            None
        } else {
            // Its own directory and group: no agent user can read there.
            let restricted_gid = resolve_gid(accounts, &cfg.isolation_restricted_group)?;
            if restricted_gid == gid {
                return refuse("isolation: restricted_group must not be the agents' group");
            }
            check_agent_dir(&cfg.isolation_restricted_dir, euid, restricted_gid)?;
            Some((cfg.isolation_restricted_dir.clone(), restricted_gid))
        };
        let mut gate = Self::new(
            Users {
                runtime: euid,
                agents,
                humans,
                restricted,
            },
            Dirs {
                gid,
                data_dir: cfg.data_dir.clone(),
                agent_dir: cfg.isolation_agent_dir.clone(),
                restricted: tier,
            },
        );
        gate.config_locked = cfg.config_root_owned;
        Ok(Some(gate))
    }

    /// The runtime's own user.
    #[must_use]
    pub fn runtime_uid(&self) -> u32 {
        self.runtime_uid
    }

    /// Whether the config file was root's as it was read: only then is the
    /// mode itself out of the runtime's user's reach (`config_locked`).
    #[must_use]
    pub fn config_locked(&self) -> bool {
        self.config_locked
    }

    /// Whether there is a restricted tier to serve: its users and its
    /// directory are set (`serves_restricted`).
    #[must_use]
    pub fn serves_restricted(&self) -> bool {
        !self.restricted.is_empty() && self.dirs.restricted.is_some()
    }
}

impl Gate for PeerGate {
    fn admit(&self, peer: Option<PeerCred>, restricted: bool) -> Option<Admitted> {
        let Some(peer) = peer else {
            tracing::warn!("api_peer_unknown");
            return None;
        };
        let allowed = if restricted {
            &self.restricted
        } else {
            &self.allowed
        };
        if !allowed.contains(&peer.uid) {
            let (uid, pid) = (peer.uid, peer.pid);
            tracing::warn!(uid, pid, restricted, "api_peer_refused");
            return None;
        }
        Some(Admitted {
            uid: Some(peer.uid),
            human_allowed: self.human.contains(&peer.uid),
            restricted_allowed: self.restricted.contains(&peer.uid),
        })
    }

    fn restricted_socket(&self) -> Option<PathBuf> {
        let (dir, _) = self.dirs.restricted.as_ref()?;
        self.serves_restricted()
            .then(|| dir.join(RESTRICTED_SOCKET))
    }

    fn publish(&self, socket: &Path) -> io::Result<()> {
        let d = &self.dirs;
        open_to(socket, d.gid, &d.data_dir, &d.agent_dir, &AGENT_FILES)?;
        tracing::info!("agent_dir_published");
        Ok(())
    }

    fn publish_restricted(&self, socket: &Path) -> io::Result<()> {
        let Some((dir, gid)) = &self.dirs.restricted else {
            return Ok(());
        };
        open_to(socket, *gid, &self.dirs.data_dir, dir, &RESTRICTED_FILES)?;
        tracing::info!("restricted_dir_published");
        Ok(())
    }
}

/// The gate for `cfg`: [`PeerGate`] with the mode on, checked; [`OpenGate`]
/// with it off.
///
/// # Errors
///
/// As [`PeerGate::from_config`]'s.
pub fn gate(cfg: &Config, euid: u32, accounts: &dyn Accounts) -> Result<Arc<dyn Gate>> {
    Ok(served(PeerGate::from_config(cfg, euid, accounts)?.as_ref()))
}

/// The gate a server asks, given what the start-up check made: that
/// [`PeerGate`], or [`OpenGate`] with the mode off.
#[must_use]
pub fn served(checked: Option<&PeerGate>) -> Arc<dyn Gate> {
    match checked {
        Some(gate) => Arc::new(gate.clone()),
        None => Arc::new(OpenGate),
    }
}

#[cfg(test)]
mod tests;
