//! `sign`: one v2 document, signed as both lists. The v2 list is the document as given; the v1 list
//! is the same without the minimums, for app builds that read only v1 and for the runner's mirror.
//!
//! It refuses a document it would not sign as given, a version that does not exceed each published
//! list's, a minimum app build lower than the published one (unless `-allow-lower-minimum`), and an
//! introduction that does not name the key. The published lists are read unverified: only the
//! document in them matters here, to keep versions and minimums moving forward.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use tilde_trust::list::{self, Document, Scheme};

use crate::document::{self, Envelope, MALFORMED};
use crate::flags::{self, Flag};
use crate::{Stop, key, read};

const FLAGS: &[Flag] = &[
    flags::text("key", "private key file"),
    flags::text(
        "in",
        "unsigned v2 document JSON: every approved release carries minimum_app",
    ),
    flags::text("out", "v1 list to write (without minimums)"),
    flags::text("out-v2", "v2 list to write"),
    flags::text(
        "previous",
        "the currently published v1 list; the new version must exceed it",
    ),
    flags::text(
        "previous-v2",
        "the currently published v2 list; the new version must exceed it",
    ),
    flags::text(
        "introduction",
        "the v1 list that named this key as successor_key (successor keys only)",
    ),
    flags::text(
        "introduction-v2",
        "the v2 list that named this key as successor_key (successor keys only)",
    ),
    flags::switch(
        "allow-lower-minimum",
        "allow lowering an approved release's minimum below -previous-v2",
    ),
];

/// Runs `sign`. Neither list is written unless both are signed.
pub fn sign(args: &[String]) -> Result<(), Stop> {
    let given = flags::parse("sign", FLAGS, args)?;
    let (out, out_v2) = (given.text("out"), given.text("out-v2"));
    if [given.text("key"), given.text("in"), out, out_v2].contains(&"") {
        return Err(Stop::Failed(
            "-key, -in, -out and -out-v2 are required".to_owned(),
        ));
    }
    let introductions = (given.text("introduction"), given.text("introduction-v2"));
    if introductions.0.is_empty() != introductions.1.is_empty() {
        return Err(Stop::Failed(
            "-introduction and -introduction-v2 go together: a successor key signs both lists"
                .to_owned(),
        ));
    }
    let key = key::read(given.text("key"))?;
    let document = next_document(&read(given.text("in"))?)?;
    for (path, scheme) in [
        (given.text("previous"), Scheme::V1),
        (given.text("previous-v2"), Scheme::V2),
    ] {
        if !path.is_empty() {
            follows(&document, path, scheme, given.on("allow-lower-minimum"))?;
        }
    }
    let introduction = |path: &str| match path {
        "" => Ok(None),
        path => read(path).map(Some),
    };
    let v1 = (introduction(introductions.0)?, Scheme::V1, "v1");
    let v2 = (introduction(introductions.1)?, Scheme::V2, "v2");
    let signed = |(introduction, scheme, name): (Option<Vec<u8>>, Scheme, &str)| {
        seal(&document, scheme, &key, introduction.as_deref())
            .map_err(|reason| format!("{name}: {reason}"))
    };
    let (v1, v2) = (signed(v1)?, signed(v2)?);
    write(out, &v1)?;
    write(out_v2, &v2)?;
    Ok(())
}

/// The document to sign, exactly as given: a reader skips a platform in `minimum_app` it does not
/// know, so a key this tool cannot write (a later platform, or a misspelt one) would otherwise
/// vanish from the signed list without a word.
fn next_document(raw: &[u8]) -> Result<Document, String> {
    let (document, _) = list::parse_document(Scheme::V2, raw).map_err(|_| {
        format!("document (a v2 document: every approved release needs minimum_app): {MALFORMED}")
    })?;
    if document::holds_all(&document::encode(&document, Scheme::V2).compact(), raw) {
        Ok(document)
    } else {
        Err("document holds a key this signer would drop, such as a platform in minimum_app it does not know; sign with a signer that writes it".to_owned())
    }
}

/// Checks that `next` may replace the list published at `path`.
fn follows(next: &Document, path: &str, scheme: Scheme, allow_lower: bool) -> Result<(), String> {
    let format = scheme.format();
    let current =
        published(path, scheme).map_err(|reason| format!("previous {format}: {reason}"))?;
    if next.version <= current.version {
        return Err(format!(
            "version {} must exceed the published {format} version {}",
            next.version, current.version
        ));
    }
    match lowered(&current, next).filter(|_| !allow_lower) {
        Some(tag) => Err(format!(
            "the minimum app build of {tag} is lower than in the published list; pass -allow-lower-minimum only to undo a mistaken raise"
        )),
        None => Ok(()),
    }
}

/// The document of the list published at `path`, unverified.
fn published(path: &str, scheme: Scheme) -> Result<Document, String> {
    let raw = read(path)?;
    let format = document::format_of(&raw).ok_or(MALFORMED)?;
    if format != scheme.format() {
        return Err(format!("format {format:?}, expected {:?}", scheme.format()));
    }
    let payload = Envelope::read(&raw)
        .and_then(|envelope| envelope.document())
        .ok_or(MALFORMED)?;
    list::parse_document(scheme, &payload)
        .map(|(document, _)| document)
        .map_err(|_| MALFORMED.to_owned())
}

/// The tag of an approved release whose minimum `next` lowers on some platform. Dropping a release's
/// macOS minimum lowers it. A v1 list names no minimum, so nothing is lower than in one.
fn lowered<'a>(current: &Document, next: &'a Document) -> Option<&'a str> {
    next.approved.iter().find_map(|release| {
        let earlier = current
            .approved
            .iter()
            .find(|earlier| earlier.digest == release.digest)?
            .minimum_app
            .as_ref()?;
        let now = release.minimum_app.as_ref()?;
        // A major version is never 0, so no minimum is lower than any.
        let macos = |minimum: Option<[u32; 3]>| minimum.unwrap_or_default();
        (now.android < earlier.android
            || now.ios < earlier.ios
            || macos(now.macos) < macos(earlier.macos))
        .then_some(release.tag.as_str())
    })
}

/// `document` as a `scheme` list signed by `key`, on one line. A successor's list carries the list
/// that named it, in the same format, so a reader that never saw that one can still follow the chain.
fn seal(
    document: &Document,
    scheme: Scheme,
    key: &SigningKey,
    introduction: Option<&[u8]>,
) -> Result<String, String> {
    let payload = document::encode(document, scheme).compact();
    list::parse_document(scheme, payload.as_bytes()).map_err(|_| MALFORMED)?;
    let message = [scheme.signing_context(), &payload].concat();
    let mut envelope = Envelope {
        format: scheme.format().to_owned(),
        payload: STANDARD.encode(&payload),
        signature: STANDARD.encode(key.sign(message.as_bytes()).to_bytes()),
        introduction: None,
    };
    if let Some(raw) = introduction {
        let introduction = Envelope::read(raw)
            .filter(|introduction| introduction.format == scheme.format())
            .and_then(|introduction| Some((introduction.document()?, introduction)))
            .and_then(|(payload, introduction)| {
                let (document, _) = list::parse_document(scheme, &payload).ok()?;
                Some((document, introduction))
            });
        let (named, introduction) =
            introduction.ok_or_else(|| format!("introduction: {MALFORMED}"))?;
        let public = STANDARD.encode(key.verifying_key().as_bytes());
        if named.successor_key.as_deref() != Some(public.as_str()) {
            return Err("introduction does not name this key as successor".to_owned());
        }
        if document.version <= named.version {
            return Err("version must exceed the introduction's version".to_owned());
        }
        envelope.introduction = Some(Box::new(introduction));
    }
    Ok(envelope.encode().compact())
}

fn write(path: &str, list: &str) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .and_then(|mut file| file.write_all(format!("{list}\n").as_bytes()))
        .map_err(|error| format!("open {path}: {error}"))
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
