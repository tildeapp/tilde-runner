//! Key checks and derivations with libsodium's exact semantics, which the runner and the apps both
//! apply to the keys they are given.
//!
//! - A device or host keeps one 32-byte seed. Its X25519 key pair is `crypto_box_seed_keypair(seed)`:
//!   the secret key is the first 32 bytes of SHA-512(seed), never the seed itself
//!   ([`box_secret`]). An Ed25519 key pair from a seed is `crypto_sign_seed_keypair(seed)`
//!   ([`sign_public_key`]).
//! - An X25519 peer key of small order makes a shared secret anyone can compute; libsodium refuses
//!   it, and so do [`seal`] and [`seal_open`] ([`small_order_x25519`]).
//! - Every Ed25519 public key a signed list holds must be a canonical encoding of a point of prime
//!   order ([`valid_signing_key`]).

use crypto_box::aead::rand_core::CryptoRngCore;
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// The size of a seed and of an X25519 or Ed25519 key.
pub const KEY_BYTES: usize = 32;
/// The Poly1305 tag.
pub const TAG_BYTES: usize = 16;
/// `crypto_box_SEALBYTES`: the ephemeral public key and the tag.
pub const SEAL_OVERHEAD_BYTES: usize = KEY_BYTES + TAG_BYTES;

/// The encodings of small-order X25519 points, the list libsodium refuses, each with the top bit
/// that X25519 ignores cleared.
pub const SMALL_ORDER_X25519: [[u8; KEY_BYTES]; 7] = [
    [0; KEY_BYTES],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    high_end(0xec),
    high_end(0xed),
    high_end(0xee),
];

/// `p - 1`, `p` and `p + 1` for `p = 2^255 - 19`: `first`, thirty `0xff` and `0x7f`.
const fn high_end(first: u8) -> [u8; KEY_BYTES] {
    let mut bytes = [0xff; KEY_BYTES];
    bytes[0] = first;
    bytes[31] = 0x7f;
    bytes
}

/// Whether `key` encodes a small-order X25519 point, in any of its encodings.
pub fn small_order_x25519(key: &[u8; KEY_BYTES]) -> bool {
    let mut masked = *key;
    if let Some(last) = masked.last_mut() {
        *last &= 0x7f;
    }
    SMALL_ORDER_X25519.contains(&masked)
}

/// The entry rule for every Ed25519 public key a signed list holds, libsodium's
/// `crypto_core_ed25519_is_valid_point`: a canonical encoding of a point of prime order (not of
/// small order, no torsion component).
pub fn valid_signing_key(bytes: &[u8; KEY_BYTES]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(bytes) else {
        return false;
    };
    let point = key.to_edwards();
    !key.is_weak() && point.is_torsion_free() && point.compress().to_bytes() == *bytes
}

/// `crypto_box_seed_keypair`'s secret key: the first 32 bytes of SHA-512(seed). The hash is wiped.
pub fn box_secret(seed: &[u8; KEY_BYTES]) -> SecretKey {
    let mut hash = Sha512::digest(seed);
    let mut bytes = Zeroizing::new([0; KEY_BYTES]);
    if let Some(first) = hash.as_slice().first_chunk::<KEY_BYTES>() {
        bytes.copy_from_slice(first);
    }
    hash.as_mut_slice().zeroize();
    SecretKey::from_bytes(*bytes)
}

/// `crypto_box_seed_keypair`'s public key.
pub fn box_public_key(seed: &[u8; KEY_BYTES]) -> [u8; KEY_BYTES] {
    box_secret(seed).public_key().to_bytes()
}

/// `crypto_box_seed_keypair`: the public key, then the secret key.
pub fn box_seed_keypair(seed: &[u8; KEY_BYTES]) -> Zeroizing<[u8; 2 * KEY_BYTES]> {
    let secret = box_secret(seed);
    let mut pair = Zeroizing::new([0; 2 * KEY_BYTES]);
    let (public, private) = pair.split_at_mut(KEY_BYTES);
    public.copy_from_slice(secret.public_key().as_bytes());
    private.copy_from_slice(&secret.to_bytes());
    pair
}

/// `crypto_sign_seed_keypair`'s public key.
pub fn sign_public_key(seed: &[u8; KEY_BYTES]) -> [u8; KEY_BYTES] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// `crypto_box_seal` to `recipient` with an ephemeral key from `rng`. `None` for a small-order
/// recipient, as libsodium refuses one.
pub fn seal(
    recipient: &[u8; KEY_BYTES],
    plaintext: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Option<Vec<u8>> {
    if small_order_x25519(recipient) {
        return None;
    }
    PublicKey::from_bytes(*recipient).seal(rng, plaintext).ok()
}

/// `crypto_box_seal_open` with `secret`. `None` when the box is shorter than
/// [`SEAL_OVERHEAD_BYTES`], its ephemeral key is of small order, or it does not open.
pub fn seal_open(secret: &SecretKey, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let ephemeral = ciphertext
        .first_chunk::<KEY_BYTES>()
        .filter(|_| ciphertext.len() >= SEAL_OVERHEAD_BYTES)?;
    if small_order_x25519(ephemeral) {
        return None;
    }
    secret.unseal(ciphertext).ok().map(Zeroizing::new)
}

/// `crypto_box_seal_open` with an X25519 key pair as libsodium holds it. The public key must be the
/// secret key's, as libsodium's sealed-box nonce binds it.
pub fn seal_open_with(
    public: &[u8; KEY_BYTES],
    secret: &[u8; KEY_BYTES],
    ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let secret = SecretKey::from_bytes(*secret);
    if secret.public_key().as_bytes() != public {
        return None;
    }
    seal_open(&secret, ciphertext)
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
