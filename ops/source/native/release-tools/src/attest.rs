//! `attest`: verifies a Tinfoil enclave the way the apps do before they talk to the runner, for the
//! uptime check (`runner/ops/uptime.yml`). It uses the apps' own client at their pin
//! (`runner/rust/fetch_sdk.py`), which proves the release of the repository the enclave runs and
//! sends requests only over the TLS key that attestation names. So the check fails when the apps'
//! verification would, and moves with every SDK update they take.
//!
//! `verify` prints `{"enclave","repo","digest","tag","status","freshness_expires_at"}` with status
//! `ok`, or with status `failed` and exit status 1; the verifier's error goes to standard error.
//! `get` accepts only a release pinned by its digest, sends one GET and prints the body whatever the
//! HTTP status, as `uptime_check.sh` expects; it exits 1 only when no verified response arrived.
//! Standard error never carries the body: `/host` holds identifiers that the public Actions log must
//! not show.

use std::error::Error;
use std::future::Future;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tilde_trust::list::is_digest;
use tinfoil::verifier::{BoxError, VerifiedFacts, parse_reference};
use tinfoil::{EnclaveHttpClient, Trust, reqwest};

use crate::flags;
use crate::json::Json;

const MAX_BODY_BYTES: usize = 1 << 20;
/// Bounds one run, the client's own retry included, so a stalled enclave fails its step rather than
/// holding the job until its timeout.
const OVERALL: Duration = Duration::from_secs(3 * 60);
const REQUEST: Duration = Duration::from_secs(60);

const USAGE: &str = "\
usage: release-tools attest verify -enclave HOST -repo OWNER/NAME[@TAG][@sha256:DIGEST]
       release-tools attest get -enclave HOST -repo OWNER/NAME@TAG@sha256:DIGEST -path /PATH";

/// Runs `attest`.
pub fn attest(args: &[String], stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(stderr, "attest: {error}");
            return 1;
        }
    };
    let code = runtime.block_on(async {
        tokio::time::timeout(OVERALL, run(&Tinfoil, args, stdout, stderr))
            .await
            .ok()
    });
    // A name lookup that never returns must not hold the process.
    runtime.shutdown_background();
    code.unwrap_or_else(|| {
        let _ = writeln!(stderr, "attest: timed out");
        1
    })
}

/// What an attestation proved about an enclave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Attested {
    repo: String,
    digest: String,
    tag: String,
    freshness_expires_at: Option<SystemTime>,
}

impl Attested {
    fn of(facts: &VerifiedFacts) -> Self {
        Attested {
            repo: facts.config_repo().to_owned(),
            digest: facts.code_digest().to_owned(),
            tag: facts.code_tag().to_owned(),
            freshness_expires_at: facts.freshness_expires_at(),
        }
    }
}

/// The release asked for: a repository, and its digest when the reference pins one.
#[derive(Debug, Clone)]
struct Wanted {
    reference: String,
    repo: String,
    digest: Option<String>,
}

impl Wanted {
    /// The apps' own check without their list: an attestation proves a release of some repository,
    /// which must be this one and, when a digest is pinned, that digest.
    fn admit(&self, attested: &Attested) -> Result<(), String> {
        if attested.repo != self.repo {
            return Err(format!(
                "attested repository {:?} is not {:?}",
                attested.repo, self.repo
            ));
        }
        if !is_digest(&attested.digest) {
            return Err("attestation has no release digest".to_owned());
        }
        match &self.digest {
            Some(pinned) if *pinned != attested.digest => Err(format!(
                "attested release {} is not the pinned {pinned}",
                attested.digest
            )),
            _ => Ok(()),
        }
    }
}

/// Reaches enclaves. The tests stand in for it, since only a live enclave has an attestation.
trait Enclaves {
    type Verified: Verified;

    /// Verifies the enclave at `host`, which must run a release that `wanted` admits.
    fn connect(
        &self,
        host: &str,
        wanted: &Wanted,
    ) -> impl Future<Output = Result<(Attested, Self::Verified), String>>;
}

/// An enclave that was verified.
trait Verified {
    /// Sends a GET to `url`, over the key the attestation names.
    fn get(&self, url: &str) -> impl Future<Output = Result<reqwest::Response, String>>;
}

struct Tinfoil;

impl Enclaves for Tinfoil {
    type Verified = EnclaveHttpClient;

    async fn connect(
        &self,
        host: &str,
        wanted: &Wanted,
    ) -> Result<(Attested, EnclaveHttpClient), String> {
        let admitted = wanted.clone();
        let client = EnclaveHttpClient::builder(host, Trust::repo(&wanted.reference))
            .verification_check(move |facts| {
                admitted.admit(&Attested::of(facts)).map_err(BoxError::from)
            })
            .connect()
            .await
            .map_err(|error| reasons(&error))?;
        let attested = client
            .last_verification_attempt()
            .map_err(|error| reasons(&error))?
            .verified_facts()
            .map(Attested::of)
            .ok_or("the client connected without a verification")?;
        Ok((attested, client))
    }
}

impl Verified for EnclaveHttpClient {
    async fn get(&self, url: &str) -> Result<reqwest::Response, String> {
        EnclaveHttpClient::get(self, url)
            .timeout(REQUEST)
            .send()
            .await
            .map_err(|error| reasons(&error))
    }
}

/// An error and what caused it, each told once.
fn reasons(error: &dyn Error) -> String {
    let mut told = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let reason = error.to_string();
        if !told.contains(&reason) {
            told.push_str(": ");
            told.push_str(&reason);
        }
        cause = error.source();
    }
    told
}

async fn run(
    enclaves: &impl Enclaves,
    args: &[String],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let command = match parse(args) {
        Ok(command) => command,
        Err(reason) => {
            let _ = writeln!(stderr, "{reason}");
            return 2;
        }
    };
    let outcome = match &command.path {
        None => verify(enclaves, &command, stdout).await,
        Some(path) => get(enclaves, &command, path, stdout, stderr).await,
    };
    match outcome {
        Ok(()) => 0,
        Err(reason) => {
            let _ = writeln!(stderr, "attest: {reason}");
            1
        }
    }
}

#[derive(Debug)]
struct Command {
    host: String,
    wanted: Wanted,
    /// The path to `get`; `verify` has none.
    path: Option<String>,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let usage = || USAGE.to_owned();
    let (name, args) = args.split_first().ok_or_else(usage)?;
    let given = flags::parse(
        "attest",
        &[
            flags::text("enclave", "enclave hostname"),
            flags::text(
                "repo",
                "OWNER/NAME, pinned as OWNER/NAME@TAG@sha256:DIGEST for get",
            ),
            flags::text("path", "absolute request path (get)"),
        ],
        args,
    )
    .map_err(|refused| match refused {
        flags::Refused::Help(_) => usage(),
        flags::Refused::Unreadable(reason) => format!("{reason}\n{USAGE}"),
    })?;
    let (host, reference, path) = (
        given.text("enclave"),
        given.text("repo"),
        given.text("path"),
    );
    if !given.rest.is_empty() || !is_host(host) || reference.is_empty() {
        return Err(usage());
    }
    let pin = parse_reference(reference).map_err(|error| format!("attest: {}", reasons(&error)))?;
    let path = match name.as_str() {
        "verify" if path.is_empty() => None,
        "get" if pin.digest.is_some() && path.starts_with('/') && !path.starts_with("//") => {
            Some(path.to_owned())
        }
        _ => return Err(usage()),
    };
    Ok(Command {
        host: host.to_owned(),
        wanted: Wanted {
            reference: reference.to_owned(),
            repo: pin.repo,
            digest: pin.digest,
        },
        path,
    })
}

/// A plain lowercase hostname: no scheme, port, user or path can ride along.
fn is_host(text: &str) -> bool {
    let end = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    text.bytes()
        .all(|byte| end(byte) || matches!(byte, b'.' | b'-'))
        && text.bytes().next().is_some_and(end)
        && text.bytes().last().is_some_and(end)
}

async fn verify(
    enclaves: &impl Enclaves,
    command: &Command,
    stdout: &mut impl Write,
) -> Result<(), String> {
    let host = &command.host;
    let connected = enclaves.connect(host, &command.wanted).await;
    let mut record = vec![("enclave", Json::text(host))];
    match &connected {
        Ok((attested, _)) => {
            record.extend([
                ("repo", Json::text(&attested.repo)),
                ("digest", Json::text(&attested.digest)),
            ]);
            if !attested.tag.is_empty() {
                record.push(("tag", Json::text(&attested.tag)));
            }
            record.push(("status", Json::text("ok")));
            if let Some(at) = attested.freshness_expires_at.and_then(rfc3339) {
                record.push(("freshness_expires_at", Json::Text(at)));
            }
        }
        Err(_) => record.extend([
            ("repo", Json::text(&command.wanted.repo)),
            ("status", Json::text("failed")),
        ]),
    }
    let record = Json::Object(record).compact();
    writeln!(stdout, "{record}").map_err(|error| error.to_string())?;
    connected
        .map(|_| ())
        .map_err(|reason| format!("verifying {host}: {reason}"))
}

async fn get(
    enclaves: &impl Enclaves,
    command: &Command,
    path: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    let host = &command.host;
    let (_, enclave) = enclaves
        .connect(host, &command.wanted)
        .await
        .map_err(|reason| format!("verifying {host}: {reason}"))?;
    let response = enclave
        .get(&format!("https://{host}{path}"))
        .await
        .map_err(|reason| format!("GET {path}: {reason}"))?;
    let status = response.status().as_u16();
    let body = body(response)
        .await
        .ok_or_else(|| format!("GET {path}: unreadable or oversized body"))?;
    let _ = writeln!(stderr, "attest: GET {path}: HTTP {status}");
    stdout.write_all(&body).map_err(|error| error.to_string())
}

/// The whole body, or `None` when it cannot be read or is longer than [`MAX_BODY_BYTES`].
async fn body(mut response: reqwest::Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY_BYTES {
            return None;
        }
    }
    Some(body)
}

/// `at` in UTC to the second, as `2026-10-14T01:00:00Z`; `None` outside the years 1970 to 9999.
fn rfc3339(at: SystemTime) -> Option<String> {
    const DAY: u64 = 24 * 60 * 60;
    let seconds = at.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let clock = seconds % DAY;
    let mut days = seconds / DAY;
    let leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let mut year = 1970;
    while let Some(rest) = days.checked_sub(if leap(year) { 366 } else { 365 }) {
        days = rest;
        year = u64::checked_add(year, 1).filter(|year| *year <= 9999)?;
    }
    let february = if leap(year) { 29 } else { 28 };
    let mut month = 1_u64;
    for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        let Some(rest) = days.checked_sub(length) else {
            break;
        };
        days = rest;
        month = month.checked_add(1)?;
    }
    Some(format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}Z",
        days.checked_add(1)?,
        clock / 3600,
        clock / 60 % 60,
        clock % 60
    ))
}

#[cfg(test)]
#[path = "attest_tests.rs"]
mod tests;
