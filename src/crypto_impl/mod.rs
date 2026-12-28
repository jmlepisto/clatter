//! Concrete implementations of crypto primitives

// Hashes
#[cfg(feature = "use-blake2")]
pub mod blake2;
#[cfg(feature = "use-blake3")]
pub mod blake3;
#[cfg(feature = "use-sha")]
pub mod sha;

// KEMs
#[cfg(feature = "use-rust-crypto-ml-kem")]
pub mod rust_crypto_ml_kem;

#[cfg(feature = "use-rust-crypto-hqc-kem")]
pub mod rust_crypto_hqc_kem;

// Ciphers
#[cfg(feature = "use-aes-gcm")]
pub mod aes;
#[cfg(feature = "use-chacha20poly1305")]
pub mod chacha;

// DHs
#[cfg(any(feature = "use-p256", feature = "use-p384", feature = "use-p521"))]
pub mod nist;
#[cfg(feature = "use-25519")]
pub mod x25519;
#[cfg(feature = "use-448")]
pub mod x448;

// RNGs
#[cfg(any(feature = "getrandom", feature = "rand"))]
pub mod random;
