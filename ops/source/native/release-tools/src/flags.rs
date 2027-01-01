//! The command line's flags: `-name value`, `-name=value` or `--name value`, and a switch by its
//! name alone. Flags end at the first argument that is not one, or after `--`; the last of a
//! repeated flag wins.

/// One flag a command takes.
pub struct Flag {
    /// Its name, without a dash.
    pub name: &'static str,
    /// Whether it stands alone (`-name`) rather than taking a value.
    pub switch: bool,
    /// What it is for.
    pub help: &'static str,
}

/// A flag that takes a value.
pub const fn text(name: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        switch: false,
        help,
    }
}

/// A flag that stands alone.
pub const fn switch(name: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        switch: true,
        help,
    }
}

/// Why a command line was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// It asks for help, which this is.
    Help(String),
    /// It is not one the command takes: the reason, then the command's usage.
    Unreadable(String),
}

/// The flags a command line gave.
#[derive(Debug, Default)]
pub struct Given {
    values: Vec<(&'static str, String)>,
    /// The arguments after the flags.
    pub rest: Vec<String>,
}

impl Given {
    /// The value of `name`, or `""` when it was not given.
    pub fn text(&self, name: &str) -> &str {
        self.values
            .iter()
            .rev()
            .find(|(given, _)| *given == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// Whether the switch `name` is on.
    pub fn on(&self, name: &str) -> bool {
        self.text(name) == "true"
    }
}

/// Reads `args` as `flags` of `command`.
pub fn parse(command: &str, flags: &[Flag], args: &[String]) -> Result<Given, Refused> {
    let refused =
        |reason: String| Refused::Unreadable(format!("{reason}\n{}", usage(command, flags)));
    let mut given = Given::default();
    let mut args = args.iter();
    while let Some(argument) = args.as_slice().first() {
        let Some(named) = argument.strip_prefix('-').filter(|named| !named.is_empty()) else {
            break;
        };
        args.next();
        if named == "-" {
            break;
        }
        let named = named.strip_prefix('-').unwrap_or(named);
        if named.starts_with(['-', '=']) {
            return Err(refused(format!("bad flag syntax: {argument}")));
        }
        let (name, value) = match named.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (named, None),
        };
        let Some(flag) = flags.iter().find(|flag| flag.name == name) else {
            if matches!(name, "help" | "h") {
                return Err(Refused::Help(usage(command, flags)));
            }
            return Err(refused(format!("flag provided but not defined: -{name}")));
        };
        let value = match (flag.switch, value) {
            (true, None) => "true",
            (true, Some(value)) => match value {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => "true",
                "0" | "f" | "F" | "false" | "FALSE" | "False" => "false",
                _ => {
                    return Err(refused(format!(
                        "invalid boolean value {value:?} for -{name}"
                    )));
                }
            },
            (false, Some(value)) => value,
            (false, None) => match args.next() {
                Some(value) => value,
                None => return Err(refused(format!("flag needs an argument: -{name}"))),
            },
        };
        given.values.push((flag.name, value.to_owned()));
    }
    given.rest = args.cloned().collect();
    Ok(given)
}

fn usage(command: &str, flags: &[Flag]) -> String {
    let mut usage = format!("Usage of {command}:");
    for flag in flags {
        let value = if flag.switch { "" } else { " VALUE" };
        usage.push_str(&format!("\n  -{}{value}\n    \t{}", flag.name, flag.help));
    }
    usage
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: &[Flag] = &[
        text("in", "input"),
        text("out", "output"),
        switch("force", ""),
    ];

    fn read(args: &[&str]) -> Result<Given, Refused> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        parse("test", FLAGS, &args)
    }

    #[test]
    fn every_spelling_of_a_flag_reads_the_same() {
        for args in [
            &["-in", "a", "-force"][..],
            &["--in", "a", "--force"],
            &["-in=a", "-force=true"],
            &["--in=a", "--force=1"],
            &["-in", "b", "-force", "-in", "a"],
        ] {
            let given = read(args).unwrap();
            assert_eq!(
                (given.text("in"), given.on("force")),
                ("a", true),
                "{args:?}"
            );
            assert_eq!(given.text("out"), "", "{args:?}");
            assert!(given.rest.is_empty(), "{args:?}");
        }
        assert!(!read(&["-force=false"]).unwrap().on("force"));
        assert!(!read(&[]).unwrap().on("force"));
        assert_eq!(read(&["-in", "-out"]).unwrap().text("in"), "-out");
        assert_eq!(read(&["-in=a=b"]).unwrap().text("in"), "a=b");
    }

    #[test]
    fn flags_end_at_the_first_other_argument() {
        for (args, rest) in [
            (&["-in", "a", "x", "-out", "b"][..], &["x", "-out", "b"][..]),
            (&["-in", "a", "--", "-out", "b"], &["-out", "b"]),
            (&["-in", "a", "-", "-out"], &["-", "-out"]),
            (&["-in", "a", "", "-out"], &["", "-out"]),
        ] {
            let given = read(args).unwrap();
            assert_eq!(given.text("in"), "a", "{args:?}");
            assert_eq!(given.text("out"), "", "{args:?}");
            assert_eq!(given.rest, rest, "{args:?}");
        }
    }

    #[test]
    fn a_flag_the_command_does_not_take_is_refused() {
        for (args, reason) in [
            (&["-inn", "a"][..], "flag provided but not defined: -inn"),
            (&["---in", "a"], "bad flag syntax: ---in"),
            (&["-=a"], "bad flag syntax: -=a"),
            (&["-in"], "flag needs an argument: -in"),
            (&["-force=yes"], "invalid boolean value \"yes\" for -force"),
        ] {
            let Err(Refused::Unreadable(told)) = read(args) else {
                panic!("{args:?} was read");
            };
            assert!(told.starts_with(reason), "{args:?}: {told}");
            assert!(told.contains("Usage of test:"), "{args:?}: {told}");
        }
        for args in [&["-h"][..], &["-help"], &["--help", "-inn"]] {
            assert!(matches!(read(args), Err(Refused::Help(_))), "{args:?}");
        }
    }
}
