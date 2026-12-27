//! `agentconnect-directory-token`: the directory operator's offline tool
//! (SPEC §13.2.1). It makes the operator's token key, issues listing tokens
//! and revokes them.
//!
//! It is a program of its own: the directory never holds the key, and has no
//! code that reads it. This one opens no connection. What it signs goes to
//! files, which the operator hands out or sends.

#[cfg(unix)]
mod args;
#[cfg(unix)]
mod commands;
#[cfg(unix)]
mod files;
#[cfg(unix)]
mod key;
#[cfg(unix)]
mod record;

/// No core dump may hold the key: none of any size, and on Linux no other
/// process of this user may attach and read it either.
#[cfg(unix)]
fn harden() -> Result<(), String> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(|e| format!("core dumps can't be turned off: {e}"))?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("core dumps can't be turned off: {e}"))?;
    Ok(())
}

#[cfg(unix)]
fn main() {
    use std::io::{BufReader, stderr, stdin};
    use std::time::{SystemTime, UNIX_EPOCH};

    use agentconnect_core::rng::Rng;

    let run = || {
        harden().map_err(args::Stop::Refused)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| args::Stop::Refused("this machine's clock is wrong".into()))?;
        let mut ctx = commands::Ctx {
            now: now.as_secs(),
            rng: Rng::os().map_err(|e| args::Stop::Refused(e.to_string()))?,
            input: &mut BufReader::new(stdin()),
            say: &mut stderr(),
        };
        commands::run(std::env::args_os().skip(1), &mut ctx)
    };
    match run() {
        Ok(said) => println!("{said}"),
        Err(args::Stop::Usage(why)) => {
            eprintln!("{why}\n\n{}", args::USAGE);
            std::process::exit(2);
        }
        Err(args::Stop::Refused(why)) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!(
        "agentconnect-directory-token runs on Unix only: it checks who can read the key file"
    );
    std::process::exit(1);
}
