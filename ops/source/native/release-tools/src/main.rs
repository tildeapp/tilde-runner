//! Tilde's release tools: the approved-releases lists that say which runner releases every app may
//! trust, and the attested check of the live runner.
//!
//! ```text
//! release-tools keygen -out KEY                  # writes the private key, prints the public key
//! release-tools sign -key KEY -in DOC.json -out LIST.json -out-v2 LIST.v2.json \
//!     [-previous CURRENT.json -previous-v2 CURRENT.v2.json] \
//!     [-introduction INTRO.json -introduction-v2 INTRO.v2.json] [-allow-lower-minimum]
//! release-tools verify -pub BASE64 -in LIST.json  # either format; prints the verified document
//! release-tools approval-key                      # prints the approval public key the apps compile in
//! release-tools attest verify -enclave HOST -repo OWNER/NAME
//! release-tools attest get -enclave HOST -repo OWNER/NAME@TAG@sha256:DIGEST -path /health
//! ```
//!
//! The list's rules are `tilde-trust`'s, the crate the runner and the apps read it with, and an
//! enclave is verified by Tinfoil's client at the apps' pin. What this crate adds is what only a
//! signer needs: writing a document ([`json`], [`document`]) and the checks before a signature
//! ([`sign`]).
//!
//! A failure prints its reason to standard error and exits 1; a command line it cannot read exits 2.

mod document;
mod flags;
mod json;
mod key;
mod sign;
mod verify;

#[cfg(feature = "attest")]
mod attest;
#[cfg(test)]
mod test_support;

use std::io::Write;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flags::Refused;
use tilde_trust::APPROVAL_PUBLIC_KEY;

const USAGE: &str = "usage: release-tools keygen|sign|verify|approval-key|attest [flags]";

/// Why a command stopped.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// Help was asked for, and is the answer.
    Help(String),
    /// The command line cannot be read.
    Usage(String),
    /// The command failed, for this reason.
    Failed(String),
}

impl From<String> for Stop {
    fn from(reason: String) -> Self {
        Stop::Failed(reason)
    }
}

impl From<Refused> for Stop {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Help(usage) => Stop::Help(usage),
            Refused::Unreadable(reason) => Stop::Usage(reason),
        }
    }
}

fn main() -> ExitCode {
    let (mut stdout, mut stderr) = (std::io::stdout().lock(), std::io::stderr().lock());
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let code = match args {
        Ok(args) => run(&args, &mut stdout, &mut stderr),
        Err(_) => {
            let _ = writeln!(stderr, "an argument is not UTF-8");
            2
        }
    };
    if stdout.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

fn run(args: &[String], stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let Some((command, rest)) = args.split_first() else {
        let _ = writeln!(stderr, "{USAGE}");
        return 1;
    };
    let outcome = match command.as_str() {
        "keygen" => key::keygen(rest, stdout),
        "sign" => sign::sign(rest),
        "verify" => verify::verify(rest, stdout, stderr),
        "approval-key" => writeln!(stdout, "{}", STANDARD.encode(APPROVAL_PUBLIC_KEY))
            .map_err(|error| Stop::Failed(error.to_string())),
        #[cfg(feature = "attest")]
        "attest" => return attest::attest(rest, stdout, stderr),
        _ => Err(Stop::Failed(format!("unknown command {command:?}"))),
    };
    match outcome {
        Ok(()) => 0,
        Err(Stop::Help(usage)) => {
            let _ = writeln!(stderr, "{usage}");
            0
        }
        Err(Stop::Usage(reason)) => {
            let _ = writeln!(stderr, "{reason}");
            2
        }
        Err(Stop::Failed(reason)) => {
            let _ = writeln!(stderr, "{reason}");
            1
        }
    }
}

/// A file's bytes, or why they could not be read, naming the file.
fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("open {path}: {error}"))
}
