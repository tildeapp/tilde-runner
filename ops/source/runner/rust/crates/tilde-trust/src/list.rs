//! Tilde's signed approved-releases list: the runner releases a client may connect to, and the
//! inference router releases a runner may use.
//!
//! A JSON envelope `{"format", "payload", "signature", "introduction"?}` carries a document signed
//! with Ed25519 over the format's signing context followed by the raw document bytes:
//!
//! ```text
//! {"format": "tilde.approved-releases.v1",
//!  "payload": base64(document bytes),
//!  "signature": base64(Ed25519("tilde.approved-releases.v1\n" || document bytes)),
//!  "introduction": <envelope>}                      // optional
//! {"version": n ≥ 1, "issued_at": RFC 3339,
//!  "approved": [{"tag", "digest"}], "revoked": [digest],
//!  "router": {"repo": owner/name, "approved": [digest], "revoked": [digest]},
//!  "successor_key": base64 Ed25519 public key}      // optional
//! ```
//!
//! Format v2 (`tilde.approved-releases.v2`, its own signing context) adds to each approved release
//! the oldest app build it serves, `minimum_app`. A list is signed by the anchor, the pinned
//! approval key, or by a successor a list signed by that key named, which then rides along as the
//! introduction (verified the same way, at most [`MAX_CHAIN`] keys deep); its version must exceed
//! the introduction's. Revocation wins over approval.
//!
//! Every field is required except `successor_key` and `introduction`, where `null` is absence.
//! Unknown fields, repeated keys, trailing data, more than [`MAX_LIST_BYTES`] or [`MAX_ENTRIES`]
//! entries per array, and malformed values make a list [`ListError::Malformed`]. The rules are the
//! strictest any earlier reader had (the crate's documentation lists them).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::json::{self, Fields, Value};
use crate::time::parse_rfc3339;
use crate::{ROUTER_REPO, policy};

/// Format string of a v1 list.
pub const FORMAT_V1: &str = "tilde.approved-releases.v1";
/// Signing context of a v1 list.
pub const SIGNING_CONTEXT_V1: &str = "tilde.approved-releases.v1\n";
/// Format string of a v2 list.
pub const FORMAT_V2: &str = "tilde.approved-releases.v2";
/// Signing context of a v2 list.
pub const SIGNING_CONTEXT_V2: &str = "tilde.approved-releases.v2\n";
/// The largest list any reader accepts.
pub const MAX_LIST_BYTES: usize = 64 * 1024;
/// The most entries in any one of the list's arrays.
pub const MAX_ENTRIES: usize = 256;
/// The most keys one envelope's chain may hold: the pinned key and its successors.
pub const MAX_CHAIN: usize = 4;
/// The largest part of an Apple (iOS or macOS) minimum: the release manifest stores each part as a
/// 32-bit signed integer.
pub const MAX_APPLE_VERSION_PART: u32 = 2_147_483_647;
/// Google Play's ceiling for an Android versionCode.
pub const MAX_VERSION_CODE: u32 = 2_100_000_000;

/// Why a list was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    /// The bytes are not a well-formed list in the expected format.
    Malformed,
    /// No signature in the list chains to the pinned key.
    BadSignature,
}

impl ListError {
    /// The category word a client reports.
    pub fn word(self) -> &'static str {
        match self {
            ListError::Malformed => "malformed",
            ListError::BadSignature => "bad_signature",
        }
    }
}

/// One wire format of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// The original list, without minimums.
    V1,
    /// The list with the oldest app build each approved release serves.
    V2,
}

impl Scheme {
    /// The envelope's format string.
    pub fn format(self) -> &'static str {
        match self {
            Scheme::V1 => FORMAT_V1,
            Scheme::V2 => FORMAT_V2,
        }
    }

    /// The bytes signed before the document.
    pub fn signing_context(self) -> &'static str {
        match self {
            Scheme::V1 => SIGNING_CONTEXT_V1,
            Scheme::V2 => SIGNING_CONTEXT_V2,
        }
    }
}

/// The iOS, Android and macOS minimums, the values every listing of one digest must agree on.
type KnownMinimum = ([u32; 3], u32, Option<[u32; 3]>);

/// The minimum a list names for one platform key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformMinimum {
    /// `[major, minor, build]`, the shape of iOS and macOS: major from 1, minor and build from 0.
    Apple([u32; 3]),
    /// A single increasing build number, the shape of Android's versionCode.
    Code(u32),
    /// A value of neither shape under a key this reader does not validate. A caller that asks for
    /// it must treat it as unreadable, never as no minimum.
    Unreadable,
}

/// The oldest app build an approved release serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMinimum {
    /// iOS `[major, minor, build]`.
    pub ios: [u32; 3],
    /// Android versionCode.
    pub android: u32,
    /// macOS `[major, minor, build]`, when the list names one.
    pub macos: Option<[u32; 3]>,
    /// Every platform key the entry names, in order, the three above included, so a caller can ask
    /// for a platform this reader does not know by name.
    pub named: Vec<(String, PlatformMinimum)>,
}

impl AppMinimum {
    fn known(&self) -> KnownMinimum {
        (self.ios, self.android, self.macos)
    }

    /// The minimum for the first of `platforms` this entry names.
    pub fn first_named<'p>(&self, platforms: &[&'p str]) -> Option<(&'p str, PlatformMinimum)> {
        platforms.iter().find_map(|platform| {
            self.named
                .iter()
                .find(|(name, _)| name == platform)
                .map(|(_, minimum)| (*platform, *minimum))
        })
    }
}

/// One approved release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The release tag.
    pub tag: String,
    /// The release digest, 64 lowercase hex.
    pub digest: String,
    /// Required in v2, refused in v1.
    pub minimum_app: Option<AppMinimum>,
}

/// The inference router section ([`policy::router_admits`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    /// The router's repository.
    pub repo: String,
    /// Router release digests the list approves. Kept as a record; no rule reads it.
    pub approved: Vec<String>,
    /// Router release digests the list revokes.
    pub revoked: Vec<String>,
}

/// The signed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Increases with every published list.
    pub version: u64,
    /// RFC 3339, as signed.
    pub issued_at: String,
    /// The approved releases.
    pub approved: Vec<Release>,
    /// Revoked release digests. Revocation wins over approval.
    pub revoked: Vec<String>,
    /// The router section.
    pub router: Router,
    /// The base64 key that may sign later lists, when this list names one.
    pub successor_key: Option<String>,
}

/// A list whose signature chains to the pinned key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The document.
    pub document: Document,
    /// `issued_at` in Unix seconds.
    pub issued_at: i64,
    /// The key that signed this document.
    pub signer: [u8; 32],
    /// The keys from the pinned key to the signer, in order.
    pub chain: Vec<[u8; 32]>,
}

impl Verified {
    /// Whether the list revokes `digest`.
    pub fn revokes(&self, digest: &str) -> bool {
        self.document
            .revoked
            .iter()
            .any(|revoked| revoked == digest)
    }

    /// Whether the list approves `digest` and does not revoke it.
    pub fn approves(&self, digest: &str) -> bool {
        !self.revokes(digest)
            && self
                .document
                .approved
                .iter()
                .any(|release| release.digest == digest)
    }

    /// The oldest app build `digest`'s release serves, when a v2 list approves it. Every listing of a
    /// digest has the same known minimums, so the first one decides.
    pub fn minimum(&self, digest: &str) -> Option<&AppMinimum> {
        if self.revokes(digest) {
            return None;
        }
        self.document
            .approved
            .iter()
            .filter(|release| release.digest == digest)
            .find_map(|release| release.minimum_app.as_ref())
    }

    /// Whether `key` is in this list's chain.
    pub fn trusts(&self, key: &[u8; 32]) -> bool {
        self.chain.contains(key)
    }

    /// The router digests this list revokes; `None` when it names a router repository other than
    /// [`ROUTER_REPO`], so it covers no router a runner uses.
    pub fn router_revoked(&self) -> Option<&[String]> {
        (self.document.router.repo == ROUTER_REPO)
            .then_some(self.document.router.revoked.as_slice())
    }

    /// Whether the SDK-verified router release `digest` may be used under this list
    /// ([`policy::router_admits`]). `router.approved` is not consulted.
    pub fn accepts_router(&self, digest: &str) -> bool {
        self.router_revoked()
            .is_some_and(|revoked| policy::router_admits(revoked, digest))
    }
}

struct Envelope {
    format: String,
    payload: String,
    signature: String,
    introduction: Option<Box<Envelope>>,
}

/// Whether `anchor` may anchor a list: an Ed25519 curve point that is not of small order. Any other
/// key verifies nothing.
pub fn valid_anchor(anchor: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(anchor).is_ok_and(|key| !key.is_weak())
}

/// A base64 Ed25519 public key as a list carries one: strict base64 of 32 bytes that encode a curve
/// point.
pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes: [u8; 32] = STANDARD.decode(text).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).is_ok().then_some(bytes)
}

/// Reads an envelope in `scheme` and checks that it chains to `anchor`, the pinned key. An anchor
/// that is not 32 bytes or not [`valid_anchor`] verifies nothing.
pub fn verify(scheme: Scheme, raw: &[u8], anchor: &[u8]) -> Result<Verified, ListError> {
    if raw.len() > MAX_LIST_BYTES {
        return Err(ListError::Malformed);
    }
    let anchor: [u8; 32] = anchor
        .try_into()
        .ok()
        .filter(valid_anchor)
        .ok_or(ListError::BadSignature)?;
    let value = json::parse(raw).ok_or(ListError::Malformed)?;
    if !json::unique_keys(&value) {
        return Err(ListError::Malformed);
    }
    let envelope = envelope(&value).ok_or(ListError::Malformed)?;
    verify_envelope(scheme, &envelope, &anchor, 1)
}

/// A string member that must be present: absence, `null` and any other kind of value are refused.
fn required_string(value: Option<&Value<'_>>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

fn envelope(value: &Value<'_>) -> Option<Envelope> {
    let fields = Fields::of(value, &["format", "payload", "signature", "introduction"])?;
    let introduction = match fields.present("introduction") {
        Some(inner) => Some(Box::new(envelope(inner)?)),
        None => None,
    };
    Some(Envelope {
        format: required_string(fields.get("format"))?,
        payload: required_string(fields.get("payload"))?,
        signature: required_string(fields.get("signature"))?,
        introduction,
    })
}

/// Ed25519's strict verification: canonical `s`, a key and `R` not of small order, and the
/// cofactorless equation. A key that is not a curve point verifies nothing.
fn signature_verifies(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    })
}

fn verify_envelope(
    scheme: Scheme,
    envelope: &Envelope,
    anchor: &[u8; 32],
    depth: usize,
) -> Result<Verified, ListError> {
    if envelope.format != scheme.format() {
        return Err(ListError::Malformed);
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| ListError::Malformed)?;
    let signature: [u8; 64] = STANDARD
        .decode(&envelope.signature)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ListError::Malformed)?;
    let mut message =
        Vec::with_capacity(scheme.signing_context().len().saturating_add(payload.len()));
    message.extend_from_slice(scheme.signing_context().as_bytes());
    message.extend_from_slice(&payload);

    let mut signer = *anchor;
    let mut chain = vec![*anchor];
    let mut introduced = None;
    if !signature_verifies(anchor, &message, &signature) {
        let Some(introduction) = envelope.introduction.as_deref() else {
            return Err(ListError::BadSignature);
        };
        if depth >= MAX_CHAIN {
            return Err(ListError::BadSignature);
        }
        let earlier = verify_envelope(scheme, introduction, anchor, depth.saturating_add(1))?;
        let successor = earlier
            .document
            .successor_key
            .as_deref()
            .and_then(decode_key)
            .ok_or(ListError::BadSignature)?;
        if !signature_verifies(&successor, &message, &signature) {
            return Err(ListError::BadSignature);
        }
        signer = successor;
        chain = earlier.chain.clone();
        chain.push(successor);
        introduced = Some(earlier);
    }
    let (document, issued_at) = parse_document(scheme, &payload)?;
    if introduced.is_some_and(|earlier| document.version <= earlier.document.version) {
        return Err(ListError::Malformed);
    }
    if let Some(successor) = document.successor_key.as_deref() {
        match decode_key(successor) {
            Some(key) if key != signer => {}
            _ => return Err(ListError::Malformed),
        }
    }
    Ok(Verified {
        document,
        issued_at,
        signer,
        chain,
    })
}

/// Strictly reads and validates an unsigned document in `scheme`. The successor key's own checks
/// (a curve point, not the signer) need the signer, so [`verify`] makes them.
pub fn parse_document(scheme: Scheme, payload: &[u8]) -> Result<(Document, i64), ListError> {
    read_document(scheme, payload).ok_or(ListError::Malformed)
}

fn read_document(scheme: Scheme, payload: &[u8]) -> Option<(Document, i64)> {
    let value = json::parse(payload)?;
    if !json::unique_keys(&value) {
        return None;
    }
    let fields = Fields::of(
        &value,
        &[
            "version",
            "issued_at",
            "approved",
            "revoked",
            "router",
            "successor_key",
        ],
    )?;
    let version = json::unsigned(fields.present("version")?)?;
    let issued_at = match fields.present("issued_at")? {
        Value::String(text) => text.clone(),
        _ => return None,
    };
    let Value::Array(approved) = fields.present("approved")? else {
        return None;
    };
    let revoked = json::string_array(fields.present("revoked")?)?;
    let router = read_router(fields.present("router")?)?;
    let successor_key = match fields.present("successor_key") {
        None => None,
        Some(Value::String(key)) if !key.is_empty() => Some(key.clone()),
        Some(_) => return None,
    };
    let approved = approved
        .iter()
        .map(|entry| read_release(scheme, entry))
        .collect::<Option<Vec<_>>>()?;
    let document = Document {
        version,
        issued_at,
        approved,
        revoked,
        router,
        successor_key,
    };
    let issued_at = validate(&document)?;
    if scheme == Scheme::V2 && !consistent_minimums(&document.approved) {
        return None;
    }
    Some((document, issued_at))
}

fn read_router(value: &Value<'_>) -> Option<Router> {
    let fields = Fields::of(value, &["repo", "approved", "revoked"])?;
    let Value::String(repo) = fields.present("repo")? else {
        return None;
    };
    Some(Router {
        repo: repo.clone(),
        approved: json::string_array(fields.present("approved")?)?,
        revoked: json::string_array(fields.present("revoked")?)?,
    })
}

/// One approved entry: exactly `{tag, digest}` in v1, and also `minimum_app` in v2.
fn read_release(scheme: Scheme, value: &Value<'_>) -> Option<Release> {
    match scheme {
        Scheme::V1 => {
            // `null` or a missing member leaves an empty tag or digest, which validation refuses.
            if *value == Value::Null {
                return Some(Release {
                    tag: String::new(),
                    digest: String::new(),
                    minimum_app: None,
                });
            }
            let fields = Fields::of(value, &["tag", "digest"])?;
            Some(Release {
                tag: json::plain_string(fields.get("tag"))?,
                digest: json::plain_string(fields.get("digest"))?,
                minimum_app: None,
            })
        }
        Scheme::V2 => {
            let fields = Fields::of(value, &["tag", "digest", "minimum_app"])?;
            let (Value::String(tag), Value::String(digest)) =
                (fields.present("tag")?, fields.present("digest")?)
            else {
                return None;
            };
            Some(Release {
                tag: tag.clone(),
                digest: digest.clone(),
                minimum_app: Some(read_minimum(fields.present("minimum_app")?)?),
            })
        }
    }
}

/// `{"ios": [major, minor, build], "android": versionCode}` and an optional `"macos"` in the iOS
/// shape. A known platform's value must be well formed or the whole list is malformed, so a
/// defective minimum never lifts that platform's gate. Any other key names a platform this reader
/// does not validate and never makes the list malformed.
fn read_minimum(value: &Value<'_>) -> Option<AppMinimum> {
    let Value::Object(members) = value else {
        return None;
    };
    let lookup = |key: &str| {
        members
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    let ios = apple_version(lookup("ios")?)?;
    let android = integer(lookup("android")?, 1, MAX_VERSION_CODE)?;
    let macos = match lookup("macos") {
        Some(value) => Some(apple_version(value)?),
        None => None,
    };
    let mut named: Vec<(String, PlatformMinimum)> = Vec::with_capacity(members.len());
    for (key, member) in members {
        let minimum = match key.as_str() {
            "ios" => PlatformMinimum::Apple(ios),
            "android" => PlatformMinimum::Code(android),
            "macos" => PlatformMinimum::Apple(macos?),
            _ => apple_version(member)
                .map(PlatformMinimum::Apple)
                .or_else(|| integer(member, 1, MAX_VERSION_CODE).map(PlatformMinimum::Code))
                .unwrap_or(PlatformMinimum::Unreadable),
        };
        // Repeated keys are refused before this; given one anyway, the last wins.
        named.retain(|(name, _)| name != key);
        named.push((key.clone(), minimum));
    }
    Some(AppMinimum {
        ios,
        android,
        macos,
        named,
    })
}

/// `[major, minor, build]`: major from 1, minor and build from 0.
fn apple_version(value: &Value<'_>) -> Option<[u32; 3]> {
    let Value::Array(parts) = value else {
        return None;
    };
    let [major, minor, build] = parts.as_slice() else {
        return None;
    };
    Some([
        integer(major, 1, MAX_APPLE_VERSION_PART)?,
        integer(minor, 0, MAX_APPLE_VERSION_PART)?,
        integer(build, 0, MAX_APPLE_VERSION_PART)?,
    ])
}

/// A JSON integer literal without sign, fraction, exponent or leading zero, of at most ten digits,
/// within `least..=most`.
fn integer(value: &Value<'_>, least: u32, most: u32) -> Option<u32> {
    let Value::Number(literal) = value else {
        return None;
    };
    let plain = literal.len() <= 10
        && literal.bytes().all(|byte| byte.is_ascii_digit())
        && (*literal == "0" || !literal.starts_with('0'));
    if !plain {
        return None;
    }
    let parsed: u64 = literal.parse().ok()?;
    let parsed = u32::try_from(parsed).ok()?;
    (least..=most).contains(&parsed).then_some(parsed)
}

fn consistent_minimums(releases: &[Release]) -> bool {
    let mut seen: Vec<(&str, KnownMinimum)> = Vec::with_capacity(releases.len());
    for release in releases {
        let Some(minimum) = release.minimum_app.as_ref() else {
            return false;
        };
        let known = minimum.known();
        match seen.iter().find(|(digest, _)| *digest == release.digest) {
            Some((_, earlier)) if *earlier != known => return false,
            Some(_) => {}
            None => seen.push((&release.digest, known)),
        }
    }
    true
}

fn validate(document: &Document) -> Option<i64> {
    let issued_at = parse_rfc3339(&document.issued_at)?;
    if document.version == 0 || !is_repo(&document.router.repo) {
        return None;
    }
    if [
        document.approved.len(),
        document.revoked.len(),
        document.router.approved.len(),
        document.router.revoked.len(),
    ]
    .iter()
    .any(|count| *count > MAX_ENTRIES)
    {
        return None;
    }
    if !document
        .approved
        .iter()
        .all(|release| is_tag(&release.tag) && is_digest(&release.digest))
    {
        return None;
    }
    [
        &document.revoked,
        &document.router.approved,
        &document.router.revoked,
    ]
    .iter()
    .all(|list| list.iter().all(|digest| is_digest(digest)))
    .then_some(issued_at)
}

/// A release digest: `^[0-9a-f]{64}$`.
pub fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A release tag: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
pub fn is_tag(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && text.len() <= 128
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// A GitHub repository: `^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`.
pub fn is_repo(text: &str) -> bool {
    let Some((owner, name)) = text.split_once('/') else {
        return false;
    };
    let mut owner_bytes = owner.bytes();
    owner_bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && owner.len() <= 39
        && owner_bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;
