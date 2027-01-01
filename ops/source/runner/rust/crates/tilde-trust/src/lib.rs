//! The trust rules Tilde's hosted runner and its apps share, written once (TDE-919).
//!
//! - [`list`]: the signed approved-releases list in formats v1 and v2, the tag, digest and repository
//!   patterns, and the list's formats and signing contexts.
//! - [`policy`]: which list to keep, what it says about one release, when to fetch again, and the
//!   inference router rule.
//! - [`json`]: the strict JSON reader the list is read with.
//! - [`time`]: the list's one timestamp.
//! - [`keys`]: the key checks and seed derivations with libsodium's semantics, and sealed boxes
//!   that refuse a small-order key.
//!
//! The list is read with the strictest rule any earlier reader had (the Go client's, the watch's Rust
//! port of it and the runner's own): exact key names, no repeated key, valid UTF-8 without a lone
//! surrogate escape, strict base64 without line breaks, Ed25519's strict verification, a valid and
//! not-weak approval key, a successor key that is a curve point, nesting of at most
//! [`json::MAX_DEPTH`] and an RFC 3339 time in its one canonical shape.
//!
//! The crate has no runtime: it opens no connections, reads no files, prints nothing and keeps no
//! state between calls. Callers fetch the list, store the last accepted copy and run the timers.

pub mod json;
pub mod keys;
pub mod list;
pub mod policy;
pub mod time;

/// The public half of the offline Tilde release-approval key, the anchor every list chains to
/// (generated 2026-10-07, TDE-354). Rotation: a list signed with it names a `successor_key`, and
/// later lists signed by the successor carry that list as their introduction; a later build replaces
/// this constant.
pub const APPROVAL_PUBLIC_KEY: [u8; 32] = [
    0xf0, 0x88, 0xbd, 0x40, 0x8b, 0x77, 0x68, 0xe1, 0x5f, 0x43, 0xaf, 0xea, 0x01, 0xe0, 0xbb, 0x69,
    0x8d, 0xd3, 0x1a, 0xdd, 0x3f, 0x3b, 0x6b, 0x8c, 0x85, 0x01, 0xa8, 0x78, 0xf5, 0xd6, 0xa2, 0xe6,
];

/// The public Tinfoil config repository every approved runner release belongs to. The SDK proves
/// which release of it an enclave runs; the list decides whether a client talks to that release.
pub const RUNNER_REPO: &str = "tildeapp/tilde-runner";

/// The inference router repository whose SDK-verified releases a runner accepts unless a list
/// revokes them ([`policy::router_admits`]).
pub const ROUTER_REPO: &str = "tinfoilsh/confidential-model-router";

/// Where the v1 list is published, for builds that read only v1.
pub const LIST_URL_V1: &str = "https://tildeapp.ai/approved-releases.json";

/// Where the v2 list, with each release's oldest app build, is published.
pub const LIST_URL_V2: &str = "https://tildeapp.ai/approved-releases.v2.json";

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;

    #[test]
    fn the_approval_key_is_the_one_the_apps_compile_in() {
        assert_eq!(
            STANDARD.encode(APPROVAL_PUBLIC_KEY),
            "8Ii9QIt3aOFfQ6/qAeC7aY3TGt0/O2uMhQGoePXWouY="
        );
        assert!(list::valid_anchor(&APPROVAL_PUBLIC_KEY));
    }
}
