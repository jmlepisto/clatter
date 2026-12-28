use core::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};

use clatter::bytearray::ByteArray;
use clatter::crypto::cipher::{AesGcm, ChaChaPoly};
use clatter::crypto::dh::{P256, P256C, P384, P384C, P521, P521C, X25519};
use clatter::crypto::hash::{Blake2b, Blake2s, Sha256, Sha512};
use clatter::crypto::hazmat::{rust_crypto_hqc_kem, X448};
use clatter::crypto::kem::rust_crypto_ml_kem;
use clatter::handshakepattern::*;
use clatter::traits::{Cipher, Dh, Hash, Kem};
use clatter::{
    rand_core, DualLayerHandshake, Handshaker, HybridDualLayerHandshake, HybridHandshakeCore,
    HybridHandshakeParams, NqHandshakeCore, NqHandshakeParams, PqHandshakeCore, PqHandshakeParams,
};

use crate::{
    hybrid_handshake_patterns, nq_handshake_patterns, pq_handshake_patterns, verify_handshake,
    TEST_MESSAGE_BUF_LEN,
};

const PSKS: &[[u8; 32]] = &[[0; 32], [1; 32], [2; 32], [3; 32]];

static RNG_CTR: AtomicU64 = AtomicU64::new(0xdeadbeef);

/// Deterministic custom RNG for testing purposes
#[derive(Default, Clone)]
struct DummyRng;

impl rand_core::TryRng for DummyRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(RNG_CTR.fetch_add(1, Ordering::Relaxed) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(RNG_CTR.fetch_add(1, Ordering::Relaxed))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dest {
            *byte = (RNG_CTR.fetch_add(1, Ordering::Relaxed) % 256) as u8;
        }
        Ok(())
    }
}

// Marker trait
impl rand_core::TryCryptoRng for DummyRng {}

#[test]
fn no_getrandom_smoke_nq_handshakes() {
    let handshakes = nq_handshake_patterns();

    for pattern in handshakes {
        no_getrandom_nq_handshake::<X25519, ChaChaPoly, Sha512>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, ChaChaPoly, Sha256>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, ChaChaPoly, Blake2b>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, ChaChaPoly, Blake2s>(pattern.clone());

        no_getrandom_nq_handshake::<X25519, AesGcm, Sha512>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, AesGcm, Sha256>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, AesGcm, Blake2b>(pattern.clone());
        no_getrandom_nq_handshake::<X25519, AesGcm, Blake2s>(pattern.clone());
    }
}

#[test]
fn no_getrandom_smoke_x448_handshakes() {
    for pattern in nq_handshake_patterns() {
        no_getrandom_nq_handshake::<X448, ChaChaPoly, Sha256>(pattern);
    }
    for pattern in hybrid_handshake_patterns() {
        no_getrandom_hybrid_handshake::<
            X448,
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            ChaChaPoly,
            Sha256,
        >(pattern);
    }
    no_getrandom_layer_handshakes::<
        rust_crypto_ml_kem::MlKem512,
        rust_crypto_ml_kem::MlKem512,
        X448,
        ChaChaPoly,
        Sha256,
    >(noise_xx(), noise_pqxx(), true);
}

#[test]
fn no_getrandom_smoke_nist_handshakes() {
    fn check<D: Dh>() {
        no_getrandom_nq_handshake::<D, ChaChaPoly, Sha256>(noise_xx());
        no_getrandom_hybrid_handshake::<
            D,
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            ChaChaPoly,
            Sha256,
        >(noise_hybrid_xx());
        no_getrandom_layer_handshakes::<
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            D,
            ChaChaPoly,
            Sha256,
        >(noise_xx(), noise_pqxx(), true);
    }
    check::<P256>();
    check::<P256C>();
    check::<P384>();
    check::<P384C>();
    check::<P521>();
    check::<P521C>();
}

#[test]
fn no_getrandom_smoke_pq_handshakes() {
    let handshakes = pq_handshake_patterns();

    fn cipher_hash_combos<EKEM: Kem, SKEM: Kem>(pattern: HandshakePattern) {
        no_getrandom_pq_handshake::<EKEM, SKEM, ChaChaPoly, Blake2b>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, ChaChaPoly, Blake2s>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, ChaChaPoly, Sha256>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, ChaChaPoly, Sha512>(pattern.clone());

        no_getrandom_pq_handshake::<EKEM, SKEM, AesGcm, Blake2b>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, AesGcm, Blake2s>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, AesGcm, Sha256>(pattern.clone());
        no_getrandom_pq_handshake::<EKEM, SKEM, AesGcm, Sha512>(pattern.clone());
    }

    for pattern in handshakes {
        cipher_hash_combos::<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512>(
            pattern.clone(),
        );
        cipher_hash_combos::<rust_crypto_ml_kem::MlKem768, rust_crypto_ml_kem::MlKem768>(
            pattern.clone(),
        );
        cipher_hash_combos::<rust_crypto_ml_kem::MlKem1024, rust_crypto_ml_kem::MlKem1024>(
            pattern.clone(),
        );
        cipher_hash_combos::<rust_crypto_hqc_kem::Hqc128, rust_crypto_hqc_kem::Hqc128>(
            pattern.clone(),
        );
        cipher_hash_combos::<rust_crypto_hqc_kem::Hqc192, rust_crypto_hqc_kem::Hqc192>(
            pattern.clone(),
        );
        cipher_hash_combos::<rust_crypto_hqc_kem::Hqc256, rust_crypto_hqc_kem::Hqc256>(
            pattern.clone(),
        );
    }
}

#[test]
fn no_getrandom_smoke_hybrid_handshakes() {
    let handshakes = hybrid_handshake_patterns();

    fn cipher_hash_combos<DH: Dh, EKEM: Kem, SKEM: Kem>(pattern: HandshakePattern) {
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Blake2b>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Blake2s>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Sha256>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Sha512>(pattern.clone());

        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Blake2b>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Blake2s>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Sha256>(pattern.clone());
        no_getrandom_hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Sha512>(pattern.clone());
    }

    for pattern in handshakes {
        cipher_hash_combos::<X25519, rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512>(
            pattern.clone(),
        );
        cipher_hash_combos::<X25519, rust_crypto_ml_kem::MlKem768, rust_crypto_ml_kem::MlKem768>(
            pattern.clone(),
        );
        cipher_hash_combos::<X25519, rust_crypto_ml_kem::MlKem1024, rust_crypto_ml_kem::MlKem1024>(
            pattern.clone(),
        );
        cipher_hash_combos::<X25519, rust_crypto_hqc_kem::Hqc128, rust_crypto_hqc_kem::Hqc128>(
            pattern.clone(),
        );
        cipher_hash_combos::<X25519, rust_crypto_hqc_kem::Hqc192, rust_crypto_hqc_kem::Hqc192>(
            pattern.clone(),
        );
        cipher_hash_combos::<X25519, rust_crypto_hqc_kem::Hqc256, rust_crypto_hqc_kem::Hqc256>(
            pattern.clone(),
        );
    }
}

#[test]
fn no_getrandom_smoke_dual_layer_handshakes() {
    let nq_handshakes = nq_handshake_patterns();
    let pq_handshakes = pq_handshake_patterns();

    fn cipher_hash_combos<EKEM: Kem, SKEM: Kem, DH: Dh>(
        nq_pattern: HandshakePattern,
        pq_pattern: HandshakePattern,
    ) {
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, ChaChaPoly, Blake2b>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, ChaChaPoly, Blake2s>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, ChaChaPoly, Sha256>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, ChaChaPoly, Sha512>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );

        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, AesGcm, Blake2b>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, AesGcm, Blake2s>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, AesGcm, Sha256>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        no_getrandom_dual_layer_handshake::<EKEM, SKEM, DH, AesGcm, Sha512>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
    }

    for nq in &nq_handshakes {
        if nq.is_one_way() {
            continue;
        }
        for pq in &pq_handshakes {
            cipher_hash_combos::<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512, X25519>(
                nq.clone(),
                pq.clone(),
            );
            cipher_hash_combos::<rust_crypto_ml_kem::MlKem768, rust_crypto_ml_kem::MlKem768, X25519>(
                nq.clone(),
                pq.clone(),
            );
            cipher_hash_combos::<
                rust_crypto_ml_kem::MlKem1024,
                rust_crypto_ml_kem::MlKem1024,
                X25519,
            >(nq.clone(), pq.clone());
            cipher_hash_combos::<rust_crypto_hqc_kem::Hqc128, rust_crypto_hqc_kem::Hqc128, X25519>(
                nq.clone(),
                pq.clone(),
            );
            cipher_hash_combos::<rust_crypto_hqc_kem::Hqc192, rust_crypto_hqc_kem::Hqc192, X25519>(
                nq.clone(),
                pq.clone(),
            );
            cipher_hash_combos::<rust_crypto_hqc_kem::Hqc256, rust_crypto_hqc_kem::Hqc256, X25519>(
                nq.clone(),
                pq.clone(),
            );
        }
    }
}

fn no_getrandom_dual_layer_handshake<EKEM: Kem, SKEM: Kem, DH: Dh, C: Cipher, H: Hash>(
    nq_pattern: HandshakePattern,
    pq_pattern: HandshakePattern,
) {
    no_getrandom_layer_handshakes::<EKEM, SKEM, DH, C, H>(nq_pattern, pq_pattern, false);
}

fn no_getrandom_layer_handshakes<EKEM: Kem, SKEM: Kem, DH: Dh, C: Cipher, H: Hash>(
    nq_pattern: HandshakePattern,
    pq_pattern: HandshakePattern,
    test_hybrid: bool,
) {
    // -- Prepare NQ handshake --

    // Generate static keys
    let alice_s = DH::genkey_rng(&mut DummyRng).unwrap();
    let alice_s_pub = alice_s.public.clone();
    let bob_s = DH::genkey_rng(&mut DummyRng).unwrap();
    let bob_s_pub = bob_s.public.clone();

    let mut alice_nq = NqHandshakeCore::<DH, C, H, DummyRng>::new(
        nq_pattern.clone(),
        b"Spinning round and round",
        true,
        Some(alice_s.clone()),
        None,
        Some(bob_s_pub.clone()),
        None,
    )
    .unwrap();

    let mut bob_nq = NqHandshakeCore::<DH, C, H, DummyRng>::new(
        nq_pattern.clone(),
        b"Spinning round and round",
        false,
        Some(bob_s.clone()),
        None,
        Some(alice_s_pub.clone()),
        None,
    )
    .unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice_nq.push_psk(psk);
        bob_nq.push_psk(psk);
    }

    // -- Prepare PQ handshake --

    // Generate static keys
    let alice_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let alice_pub = alice_keys.public.clone();
    let bob_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let bob_pub = bob_keys.public.clone();

    let mut alice_pq = PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new(
        pq_pattern.clone(),
        b"Stumbling all around",
        true,
        Some(alice_keys.clone()),
        None,
        Some(bob_pub.clone()),
        None,
    )
    .unwrap();

    let mut bob_pq = PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new(
        pq_pattern.clone(),
        b"Stumbling all around",
        false,
        Some(bob_keys.clone()),
        None,
        Some(alice_pub.clone()),
        None,
    )
    .unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice_pq.push_psk(psk);
        bob_pq.push_psk(psk);
    }

    // -- Prepare dual layer handshake --
    let alice = DualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(alice_nq, alice_pq);
    let bob = DualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(bob_nq, bob_pq);

    verify_handshake(alice, bob);
    if test_hybrid {
        let mut alice_nq = NqHandshakeCore::<DH, C, H, DummyRng>::new(
            nq_pattern.clone(),
            b"Spinning round and round",
            true,
            Some(alice_s),
            None,
            Some(bob_s_pub),
            None,
        )
        .unwrap();
        let mut bob_nq = NqHandshakeCore::<DH, C, H, DummyRng>::new(
            nq_pattern,
            b"Spinning round and round",
            false,
            Some(bob_s),
            None,
            Some(alice_s_pub),
            None,
        )
        .unwrap();
        for psk in PSKS {
            alice_nq.push_psk(psk);
            bob_nq.push_psk(psk);
        }

        let mut alice_pq = PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new(
            pq_pattern.clone(),
            b"Stumbling all around",
            true,
            Some(alice_keys),
            None,
            Some(bob_pub),
            None,
        )
        .unwrap();
        let mut bob_pq = PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new(
            pq_pattern.clone(),
            b"Stumbling all around",
            false,
            Some(bob_keys),
            None,
            Some(alice_pub),
            None,
        )
        .unwrap();
        for psk in PSKS {
            alice_pq.push_psk(psk);
            bob_pq.push_psk(psk);
        }

        let alice =
            HybridDualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(alice_nq, alice_pq);
        let bob = HybridDualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(bob_nq, bob_pq);
        verify_handshake(alice, bob);
    }
}

fn no_getrandom_nq_handshake<DH: Dh, C: Cipher, H: Hash>(pattern: HandshakePattern) {
    // Generate static keys
    let alice_s = DH::genkey_rng(&mut DummyRng).unwrap();
    let alice_s_pub = alice_s.public.clone();
    let bob_s = DH::genkey_rng(&mut DummyRng).unwrap();
    let bob_s_pub = bob_s.public.clone();

    let alice_params = NqHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Spinning round and round")
        .with_s(alice_s)
        .with_rs(bob_s_pub);
    let mut alice = NqHandshakeCore::<DH, C, H, DummyRng>::new_with_params(alice_params).unwrap();

    let bob_params = NqHandshakeParams::new(pattern, false)
        .with_prologue(b"Spinning round and round")
        .with_s(bob_s)
        .with_rs(alice_s_pub);
    let mut bob = NqHandshakeCore::<DH, C, H, DummyRng>::new_with_params(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}

fn no_getrandom_pq_handshake<EKEM: Kem, SKEM: Kem, C: Cipher, H: Hash>(pattern: HandshakePattern) {
    // Generate static keys
    let alice_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let alice_pub = alice_keys.public.clone();
    let bob_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let bob_pub = bob_keys.public.clone();

    let alice_params = PqHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Stumbling all around")
        .with_s(alice_keys)
        .with_rs(bob_pub);
    let mut alice =
        PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new_with_params(alice_params).unwrap();

    let bob_params = PqHandshakeParams::new(pattern, false)
        .with_prologue(b"Stumbling all around")
        .with_s(bob_keys)
        .with_rs(alice_pub);
    let mut bob =
        PqHandshakeCore::<EKEM, SKEM, C, H, DummyRng>::new_with_params(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}

fn no_getrandom_hybrid_handshake<DH: Dh, EKEM: Kem, SKEM: Kem, C: Cipher, H: Hash>(
    pattern: HandshakePattern,
) {
    // Generate static keys
    let alice_dh_keys = DH::genkey_rng(&mut DummyRng).unwrap();
    let alice_dh_pub = alice_dh_keys.public.clone();
    let bob_dh_keys = DH::genkey_rng(&mut DummyRng).unwrap();
    let bob_dh_pub = bob_dh_keys.public.clone();

    let alice_kem_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let alice_kem_pub = alice_kem_keys.public.clone();
    let bob_kem_keys = SKEM::genkey_rng(&mut DummyRng).unwrap();
    let bob_kem_pub = bob_kem_keys.public.clone();

    let alice_params = HybridHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Stumbling all around")
        .with_s(alice_dh_keys)
        .with_rs(bob_dh_pub)
        .with_s_kem(alice_kem_keys)
        .with_rs_kem(bob_kem_pub);

    let mut alice =
        HybridHandshakeCore::<DH, EKEM, SKEM, C, H, DummyRng>::new(alice_params).unwrap();

    let bob_params = HybridHandshakeParams::new(pattern.clone(), false)
        .with_prologue(b"Stumbling all around")
        .with_s(bob_dh_keys)
        .with_rs(alice_dh_pub)
        .with_s_kem(bob_kem_keys)
        .with_rs_kem(alice_kem_pub);

    let mut bob = HybridHandshakeCore::<DH, EKEM, SKEM, C, H, DummyRng>::new(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}
