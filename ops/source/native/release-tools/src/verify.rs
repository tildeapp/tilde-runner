//! `verify`: checks a signed list of either format as an app does, and prints its document.

use std::io::Write;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tilde_trust::list::{self, ListError, Scheme};

use crate::document::{self, MALFORMED};
use crate::{Stop, flags, read};

/// What a list whose signature does not chain to the trusted key is refused with.
const BAD_SIGNATURE: &str = "approval list signature invalid";

/// Runs `verify`: the document to `stdout`, and who signed it to `stderr`.
pub fn verify(
    args: &[String],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), Stop> {
    let given = flags::parse(
        "verify",
        &[
            flags::text(
                "pub",
                "trusted approval public key (base64), normally the app's compiled key",
            ),
            flags::text("in", "signed list, v1 or v2"),
        ],
        args,
    )?;
    let anchor = list::decode_key(given.text("pub"))
        .ok_or_else(|| "-pub must be a base64 Ed25519 public key".to_owned())?;
    let raw = read(given.text("in"))?;
    let raw = raw.trim_ascii();
    let format = document::format_of(raw).unwrap_or_default();
    let scheme = [Scheme::V1, Scheme::V2]
        .into_iter()
        .find(|scheme| scheme.format() == format)
        .ok_or_else(|| MALFORMED.to_owned())?;
    let verified = list::verify(scheme, raw, &anchor).map_err(|error| match error {
        ListError::Malformed => MALFORMED.to_owned(),
        ListError::BadSignature => BAD_SIGNATURE.to_owned(),
    })?;
    let document = document::encode(&verified.document, scheme).indented();
    writeln!(stdout, "{document}").map_err(|error| error.to_string())?;
    let _ = writeln!(
        stderr,
        "verified: {} version {}, signer {}, chain length {}",
        scheme.format(),
        verified.document.version,
        STANDARD.encode(verified.signer),
        verified.chain.len()
    );
    Ok(())
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
