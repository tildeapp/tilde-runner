//! What a reader does with verified lists: which one to keep, what it says about one release, when
//! to fetch again, and which inference router a runner may use.
//!
//! Pure functions: the caller stores the accepted list's bytes and passes them back in, and runs
//! the timers and the fetch itself. Every answer depends only on the arguments.

use crate::list::{self, ListError, PlatformMinimum, Scheme, Verified};

/// How long a fetched list is used before the next fetch: a revocation takes effect within one
/// interval.
pub const REFRESH_INTERVAL_MS: i64 = 10 * 60 * 1000;
/// The least time between two fetch attempts, a failed one or one a refused release asked for.
pub const RETRY_INTERVAL_MS: i64 = 60 * 1000;
/// A list older than this is stale. A stale list is still used: staleness warns, it does not
/// refuse.
pub const MAX_AGE_SECONDS: i64 = 7 * 24 * 60 * 60;
/// How long one fetch of the list may take.
pub const FETCH_TIMEOUT_MS: i64 = 10 * 1000;

/// What became of a fetched list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acceptance {
    /// It verified and moves forward from the stored list: store it in place of the stored one.
    Accepted,
    /// It is byte for byte the stored list.
    Unchanged,
    /// It is not a well-formed list.
    Malformed,
    /// It does not chain to the pinned key.
    BadSignature,
    /// Its version is below the stored list's.
    Rollback,
    /// It has the stored list's version but other bytes.
    Equivocation,
    /// It is signed by a key the stored list's signer replaced: once a successor has signed a list
    /// this reader accepted, the earlier key is retired.
    RetiredKey,
}

impl Acceptance {
    /// The category word a client reports.
    pub fn word(self) -> &'static str {
        match self {
            Acceptance::Accepted => "accepted",
            Acceptance::Unchanged => "unchanged",
            Acceptance::Malformed => "malformed",
            Acceptance::BadSignature => "bad_signature",
            Acceptance::Rollback => "rollback",
            Acceptance::Equivocation => "equivocation",
            Acceptance::RetiredKey => "retired_key",
        }
    }

    /// Whether the fetch counts as a success for the refresh timer: an accepted list and the same
    /// list again both do.
    pub fn is_success(self) -> bool {
        matches!(self, Acceptance::Accepted | Acceptance::Unchanged)
    }

    /// Whether the caller must store the fetched bytes in place of its stored list.
    pub fn stores(self) -> bool {
        self == Acceptance::Accepted
    }
}

impl From<ListError> for Acceptance {
    fn from(error: ListError) -> Self {
        match error {
            ListError::Malformed => Acceptance::Malformed,
            ListError::BadSignature => Acceptance::BadSignature,
        }
    }
}

/// The stored list, if it still verifies. A stored copy that does not verify counts as none.
pub fn current(scheme: Scheme, anchor: &[u8], stored: Option<&[u8]>) -> Option<Verified> {
    stored
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| list::verify(scheme, raw, anchor).ok())
}

/// Whether the verified `fetched` list, read from `fetched_raw`, replaces the verified `held` one,
/// read from `held_raw`: [`Acceptance::Accepted`], [`Acceptance::Unchanged`],
/// [`Acceptance::Rollback`], [`Acceptance::Equivocation`] or [`Acceptance::RetiredKey`]. A newer
/// list must chain through the held list's signer, so a key a successor retired stays retired.
pub fn succession(
    held: &Verified,
    held_raw: &[u8],
    fetched: &Verified,
    fetched_raw: &[u8],
) -> Acceptance {
    if fetched.document.version < held.document.version {
        Acceptance::Rollback
    } else if fetched.document.version == held.document.version {
        if held_raw == fetched_raw {
            Acceptance::Unchanged
        } else {
            Acceptance::Equivocation
        }
    } else if !fetched.trusts(&held.signer) {
        Acceptance::RetiredKey
    } else {
        Acceptance::Accepted
    }
}

/// Decides whether `fetched` replaces `stored`, and returns that decision with the list that is
/// current afterwards.
pub fn accept(
    scheme: Scheme,
    anchor: &[u8],
    stored: Option<&[u8]>,
    fetched: &[u8],
) -> (Acceptance, Option<Verified>) {
    let held = stored.and_then(|raw| current(scheme, anchor, Some(raw)).map(|list| (list, raw)));
    let verified = match list::verify(scheme, fetched, anchor) {
        Ok(verified) => verified,
        Err(error) => return (error.into(), held.map(|(list, _)| list)),
    };
    let Some((held, held_raw)) = held else {
        return (Acceptance::Accepted, Some(verified));
    };
    match succession(&held, held_raw, &verified, fetched) {
        Acceptance::Accepted => (Acceptance::Accepted, Some(verified)),
        outcome => (outcome, Some(held)),
    }
}

/// What the current list says about one release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The list approves the release and does not revoke it.
    Approved,
    /// The list revokes the release.
    Revoked,
    /// The list names the release in neither set. Fetch the list once more ahead of its interval
    /// before refusing; see [`fetch_due_at`] with `early`.
    NotApproved,
    /// No verified list is stored, so nothing is approved.
    Unavailable,
}

impl Verdict {
    /// The category word a client reports.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Approved => "approved",
            Verdict::Revoked => "release_revoked",
            Verdict::NotApproved => "not_approved",
            Verdict::Unavailable => "list_unavailable",
        }
    }
}

/// The decision about one release under the stored list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What the list says about the release.
    pub verdict: Verdict,
    /// The current list's version, when there is one.
    pub version: Option<u64>,
    /// The current list's `issued_at`, Unix seconds, when there is one.
    pub issued_at: Option<i64>,
    /// Whether the current list is older than [`MAX_AGE_SECONDS`] at the time asked about.
    pub stale: bool,
    /// For an approved release, the minimum the list names for the first of the caller's platform
    /// keys it names at all. `None` when it names none of them, or for a v1 list.
    pub minimum: Option<(String, PlatformMinimum)>,
}

/// Decides `digest` under the stored list at `now_seconds`. `platforms` are the caller's platform
/// keys in order of preference; the first one the release's entry names gives the minimum, so a
/// watch passes `["watchos", "ios"]` and is held to the iOS minimum until a list names a watch one.
pub fn decide(
    scheme: Scheme,
    anchor: &[u8],
    stored: Option<&[u8]>,
    digest: &str,
    platforms: &[&str],
    now_seconds: i64,
) -> Decision {
    let Some(current) = current(scheme, anchor, stored) else {
        return Decision {
            verdict: Verdict::Unavailable,
            version: None,
            issued_at: None,
            stale: false,
            minimum: None,
        };
    };
    let verdict = if current.revokes(digest) {
        Verdict::Revoked
    } else if current.approves(digest) {
        Verdict::Approved
    } else {
        Verdict::NotApproved
    };
    let minimum = (verdict == Verdict::Approved)
        .then(|| current.minimum(digest))
        .flatten()
        .and_then(|minimum| minimum.first_named(platforms))
        .map(|(platform, minimum)| (platform.to_owned(), minimum));
    Decision {
        verdict,
        version: Some(current.document.version),
        issued_at: Some(current.issued_at),
        stale: now_seconds.saturating_sub(current.issued_at) > MAX_AGE_SECONDS,
        minimum,
    }
}

/// What the caller remembers about its fetches. A fresh launch starts with neither time and
/// fetches at once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FetchHistory {
    /// Whether a verified list is stored.
    pub has_list: bool,
    /// When a fetch last ended in [`Acceptance::is_success`], Unix milliseconds.
    pub last_success_ms: Option<i64>,
    /// When a fetch was last started, Unix milliseconds.
    pub last_attempt_ms: Option<i64>,
}

/// The earliest Unix millisecond at which the next fetch may start: fetch when the current time is
/// at or past it. A list is due every [`REFRESH_INTERVAL_MS`], at once when none is stored, and at
/// once when `early`; and attempts are at least [`RETRY_INTERVAL_MS`] apart in every case.
///
/// Pass `early` when [`decide`] answered [`Verdict::NotApproved`], then decide again after the
/// fetch. If that fetch was started but did not finish within [`FETCH_TIMEOUT_MS`], the release is
/// unconfirmed rather than refused: report [`Verdict::Unavailable`]. Pass it too when another party
/// reports a list version above the current one. The caller shares one fetch in flight among
/// everyone waiting.
pub fn fetch_due_at(history: FetchHistory, early: bool) -> i64 {
    let due = match history.last_success_ms {
        Some(success) if history.has_list && !early => success.saturating_add(REFRESH_INTERVAL_MS),
        _ => i64::MIN,
    };
    let retry = history.last_attempt_ms.map_or(i64::MIN, |attempt| {
        attempt.saturating_add(RETRY_INTERVAL_MS)
    });
    due.max(retry)
}

/// The inference router rule: the SDK proves the router's code release against [`crate::ROUTER_REPO`],
/// and a runner then uses that release if and only if it holds a verified list for that repository
/// ([`Verified::router_revoked`]) and `digest` is a well-formed digest the list does not revoke. A
/// non-canonical form, such as upper case, is refused rather than compared against the lower-case
/// revocations.
pub fn router_admits<'a>(revoked: impl IntoIterator<Item = &'a String>, digest: &str) -> bool {
    list::is_digest(digest) && !revoked.into_iter().any(|revoked| revoked == digest)
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
