//! Writing the documents and envelopes `tilde-trust` reads.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tilde_trust::json::{self, Fields, Value};
use tilde_trust::list::{AppMinimum, Document, Release, Scheme};

use crate::json::Json;

/// What a malformed list or document is refused with.
pub const MALFORMED: &str = "approval list malformed";

/// `document` as `scheme` writes it: v1 leaves out every release's minimum.
pub fn encode(document: &Document, scheme: Scheme) -> Json {
    let texts = |items: &[String]| Json::Array(items.iter().map(|item| Json::text(item)).collect());
    let mut members = vec![
        ("version", Json::Number(document.version)),
        ("issued_at", Json::text(&document.issued_at)),
        (
            "approved",
            Json::Array(
                document
                    .approved
                    .iter()
                    .map(|release| encode_release(release, scheme))
                    .collect(),
            ),
        ),
        ("revoked", texts(&document.revoked)),
        (
            "router",
            Json::Object(vec![
                ("repo", Json::text(&document.router.repo)),
                ("approved", texts(&document.router.approved)),
                ("revoked", texts(&document.router.revoked)),
            ]),
        ),
    ];
    if let Some(key) = &document.successor_key {
        members.push(("successor_key", Json::text(key)));
    }
    Json::Object(members)
}

fn encode_release(release: &Release, scheme: Scheme) -> Json {
    let mut members = vec![
        ("tag", Json::text(&release.tag)),
        ("digest", Json::text(&release.digest)),
    ];
    if let (Scheme::V2, Some(minimum)) = (scheme, &release.minimum_app) {
        members.push(("minimum_app", encode_minimum(minimum)));
    }
    Json::Object(members)
}

/// The platforms this tool can write: a reader skips any other, so [`holds_all`] refuses to sign one.
fn encode_minimum(minimum: &AppMinimum) -> Json {
    let version = |parts: [u32; 3]| {
        Json::Array(
            parts
                .iter()
                .map(|part| Json::Number(u64::from(*part)))
                .collect(),
        )
    };
    let mut members = vec![
        ("ios", version(minimum.ios)),
        ("android", Json::Number(u64::from(minimum.android))),
    ];
    if let Some(macos) = minimum.macos {
        members.push(("macos", version(macos)));
    }
    Json::Object(members)
}

/// Whether the JSON `written` holds everything the JSON `given` does, whatever the order of an
/// object's members.
pub fn holds_all(written: &str, given: &[u8]) -> bool {
    match (json::parse(written.as_bytes()), json::parse(given)) {
        (Some(written), Some(given)) => same(&written, &given),
        _ => false,
    }
}

fn same(left: &Value<'_>, right: &Value<'_>) -> bool {
    match (left, right) {
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(name, value)| {
                    right
                        .iter()
                        .any(|(other, member)| other == name && same(value, member))
                })
        }
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same(left, right))
        }
        _ => left == right,
    }
}

/// A signed list as it travels, unverified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The list's format.
    pub format: String,
    /// The document, base64.
    pub payload: String,
    /// The signature, base64.
    pub signature: String,
    /// The list that named this one's signer, when a successor signed it.
    pub introduction: Option<Box<Envelope>>,
}

impl Envelope {
    /// Reads an envelope whose members are exactly these, each once.
    pub fn read(raw: &[u8]) -> Option<Self> {
        let value = json::parse(raw)?;
        json::unique_keys(&value).then(|| Self::of(&value))?
    }

    fn of(value: &Value<'_>) -> Option<Self> {
        let fields = Fields::of(value, &["format", "payload", "signature", "introduction"])?;
        let text = |name: &str| match fields.get(name)? {
            Value::String(text) => Some(text.clone()),
            _ => None,
        };
        Some(Envelope {
            format: text("format")?,
            payload: text("payload")?,
            signature: text("signature")?,
            introduction: match fields.present("introduction") {
                Some(inner) => Some(Box::new(Self::of(inner)?)),
                None => None,
            },
        })
    }

    /// The document's bytes.
    pub fn document(&self) -> Option<Vec<u8>> {
        STANDARD.decode(&self.payload).ok()
    }

    /// The envelope as it is written.
    pub fn encode(&self) -> Json {
        let mut members = vec![
            ("format", Json::text(&self.format)),
            ("payload", Json::text(&self.payload)),
            ("signature", Json::text(&self.signature)),
        ];
        if let Some(introduction) = &self.introduction {
            members.push(("introduction", introduction.encode()));
        }
        Json::Object(members)
    }
}

/// The format an envelope names, whatever else it holds: `None` for what is not a JSON object, and
/// `""` for one that names none.
pub fn format_of(raw: &[u8]) -> Option<String> {
    let value = json::parse(raw)?;
    let Value::Object(members) = &value else {
        return None;
    };
    let format = members.iter().rev().find(|(name, _)| name == "format");
    json::plain_string(format.map(|(_, value)| value))
}
