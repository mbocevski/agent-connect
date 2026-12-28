//! The command line.

use std::collections::BTreeMap;
use std::ffi::OsString;

use crate::files::clean;

/// Shown with a command line that isn't understood.
pub const USAGE: &str = "\
usage:
  agentconnect-directory-token key create <file>
  agentconnect-directory-token key show <file>
  agentconnect-directory-token record create --record <file> --directory <host> --public-key <key>
  agentconnect-directory-token record add-key --record <file> --public-key <key>
  agentconnect-directory-token record import --record <file> <listing.json>...
  agentconnect-directory-token issue --key <file> --record <file> --name <name>
      --identity <ac:v0:...> [--owner-domain <domain>] [--days <1 to 90>]
      [--out <directory>] [--expect-key <key>]
  agentconnect-directory-token revoke --key <file> --reason <text>
      (--name <name> --record <file> | --listing <file> | --token-id <id>)
      [--record <file>] [--out <directory>] [--expect-key <key>]

The key itself is only ever read from its file. Nothing is sent anywhere.";

/// Why a command did nothing, or stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// The command line isn't one of [`USAGE`]'s.
    Usage(String),
    /// Refused, or failed.
    Refused(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Self::Refused(why)
    }
}

/// A command's options, and what follows them.
#[derive(Debug, Default)]
pub struct Args {
    options: BTreeMap<String, String>,
    pub rest: Vec<String>,
}

impl Args {
    /// `given`, of which only the options `known` may be there, each once.
    pub fn parse(given: Vec<String>, known: &[&str]) -> Result<Self, Stop> {
        let mut args = Self::default();
        let mut given = given.into_iter();
        while let Some(arg) = given.next() {
            let Some(option) = arg.strip_prefix("--") else {
                args.rest.push(arg);
                continue;
            };
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                None => (option.to_owned(), None),
            };
            if !known.contains(&name.as_str()) {
                return Err(Stop::Usage(format!("unknown option --{}", clean(&name))));
            }
            let Some(value) = value.or_else(|| given.next()) else {
                return Err(Stop::Usage(format!("--{name} needs a value")));
            };
            if args.options.insert(name.clone(), value).is_some() {
                return Err(Stop::Usage(format!("--{name} is given twice")));
            }
        }
        Ok(args)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    pub fn need(&self, name: &str) -> Result<&str, Stop> {
        self.get(name)
            .ok_or_else(|| Stop::Usage(format!("--{name} is missing")))
    }

    /// Nothing may follow the options.
    pub fn alone(self) -> Result<Self, Stop> {
        match self.rest.first() {
            None => Ok(self),
            Some(more) => Err(Stop::Usage(format!("unexpected argument {more:?}"))),
        }
    }

    /// The one file that follows.
    pub fn one(&self) -> Result<&str, Stop> {
        match &self.rest[..] {
            [file] => Ok(file),
            _ => Err(Stop::Usage("one file is needed".into())),
        }
    }
}

/// The command line as text.
pub fn text(given: impl Iterator<Item = OsString>) -> Result<Vec<String>, Stop> {
    given
        .map(|a| {
            a.into_string()
                .map_err(|_| Stop::Usage("the command line isn't UTF-8".into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(given: &[&str]) -> Result<Args, Stop> {
        let given = given.iter().map(|s| (*s).to_owned()).collect();
        Args::parse(given, &["name", "token-id"])
    }

    #[test]
    fn options_take_the_next_argument_as_it_is() {
        // A token id may start with a hyphen.
        let args = parse(&["--token-id", "--x", "--name=a=b", "f"]).unwrap();
        assert_eq!(args.get("token-id"), Some("--x"));
        assert_eq!(args.need("name").unwrap(), "a=b");
        assert_eq!(args.one().unwrap(), "f");
    }

    #[test]
    fn a_command_line_that_isnt_understood_is_refused() {
        for (given, why) in [
            (&["--key", "k"][..], "unknown option --key"),
            (&["--name"], "--name needs a value"),
            (&["--name", "a", "--name=b"], "--name is given twice"),
        ] {
            assert_eq!(parse(given).unwrap_err(), Stop::Usage(why.into()));
        }
        assert!(parse(&["f"]).unwrap().alone().is_err());
        assert!(parse(&["f", "g"]).unwrap().one().is_err());
        assert!(parse(&[]).unwrap().need("name").is_err());
        let invalid = std::os::unix::ffi::OsStringExt::from_vec(vec![0xff]);
        assert!(text(std::iter::once(invalid)).is_err());
    }
}
