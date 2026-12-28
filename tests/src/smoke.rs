use clatter::crypto::cipher::{AesGcm, ChaChaPoly};
use clatter::crypto::dh::{P256, P256C, P384, P384C, P521, P521C, X25519, X448};
use clatter::crypto::hash::{Blake2b, Blake2s, Blake3, Sha256, Sha512};
use clatter::crypto::hazmat::rust_crypto_hqc_kem;
use clatter::crypto::kem::rust_crypto_ml_kem;
use clatter::handshakepattern::*;
use clatter::traits::{Cipher, Dh, Hash, Kem};
use clatter::{
    DualLayerHandshake, Handshaker, HybridDualLayerHandshake, HybridHandshake,
    HybridHandshakeParams, NqHandshake, NqHandshakeParams, PqHandshake, PqHandshakeParams,
};

use crate::{
    hybrid_handshake_patterns, nq_handshake_patterns, pq_handshake_patterns, verify_handshake,
    TEST_MESSAGE_BUF_LEN,
};

const PSKS: &[[u8; 32]] = &[[0; 32], [1; 32], [2; 32], [3; 32]];

#[test]
fn smoke_blake3_handshakes() {
    nq_handshake::<X25519, ChaChaPoly, Blake3>(noise_nn());
    nq_handshake::<X25519, ChaChaPoly, Blake3>(noise_nn_psk2());
    pq_handshake::<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512, AesGcm, Blake3>(
        noise_pqnn(),
    );
    hybrid_handshake::<
        X25519,
        rust_crypto_ml_kem::MlKem512,
        rust_crypto_ml_kem::MlKem512,
        ChaChaPoly,
        Blake3,
    >(noise_hybrid_nn());
}

#[test]
fn blake3_snow_interoperability() {
    const NAME: &str = "Noise_NN_25519_ChaChaPoly_BLAKE3";
    for clatter_initiates in [true, false] {
        let mut clatter = NqHandshake::<X25519, ChaChaPoly, Blake3>::new(
            noise_nn(),
            b"prologue",
            clatter_initiates,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let builder = snow::Builder::new(NAME.parse().unwrap())
            .prologue(b"prologue")
            .unwrap();
        let mut snow = if clatter_initiates {
            builder.build_responder().unwrap()
        } else {
            builder.build_initiator().unwrap()
        };
        assert_eq!(clatter.get_name().as_str(), NAME);
        let mut message = [0; 512];
        let mut payload = [0; 512];
        for data in [b"first".as_slice(), b"second".as_slice()] {
            if clatter.is_write_turn() {
                let n = clatter.write_message(data, &mut message).unwrap();
                let n = snow.read_message(&message[..n], &mut payload).unwrap();
                assert_eq!(&payload[..n], data);
            } else {
                let n = snow.write_message(data, &mut message).unwrap();
                let n = clatter.read_message(&message[..n], &mut payload).unwrap();
                assert_eq!(&payload[..n], data);
            }
        }
        assert_eq!(
            clatter.finalize().unwrap().get_handshake_hash().as_slice(),
            snow.get_handshake_hash()
        );
    }
}

#[test]
fn role_specific_builder_constructors() {
    type Nq = NqHandshake<X25519, ChaChaPoly, Sha256>;
    type Pq =
        PqHandshake<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512, ChaChaPoly, Sha256>;
    type Hybrid = HybridHandshake<
        X25519,
        rust_crypto_ml_kem::MlKem512,
        rust_crypto_ml_kem::MlKem512,
        ChaChaPoly,
        Sha256,
    >;

    let dh_keys = X25519::genkey().unwrap();
    let kem_keys = rust_crypto_ml_kem::MlKem512::genkey().unwrap();
    let prologue = b"role-specific constructors";

    let alice = Nq::new_with_params(
        NqHandshakeParams::new_initiator(noise_nk())
            .with_prologue(prologue)
            .with_rs(dh_keys.public),
    )
    .unwrap();
    let bob = Nq::new_with_params(
        NqHandshakeParams::new_responder(noise_nk())
            .with_prologue(prologue)
            .with_s(dh_keys.clone()),
    )
    .unwrap();
    assert!(alice.is_initiator() && alice.is_write_turn());
    assert!(!bob.is_initiator() && !bob.is_write_turn());
    verify_handshake(alice, bob);

    let alice = Pq::new_with_params(
        PqHandshakeParams::new_initiator(noise_pqnk())
            .with_prologue(prologue)
            .with_rs(kem_keys.public.clone()),
    )
    .unwrap();
    let bob = Pq::new_with_params(
        PqHandshakeParams::new_responder(noise_pqnk())
            .with_prologue(prologue)
            .with_s(kem_keys.clone()),
    )
    .unwrap();
    assert!(alice.is_initiator() && alice.is_write_turn());
    assert!(!bob.is_initiator() && !bob.is_write_turn());
    verify_handshake(alice, bob);

    let alice = Hybrid::new(
        HybridHandshakeParams::new_initiator(noise_hybrid_nk())
            .with_prologue(prologue)
            .with_rs(dh_keys.public)
            .with_rs_kem(kem_keys.public.clone()),
    )
    .unwrap();
    let bob = Hybrid::new(
        HybridHandshakeParams::new_responder(noise_hybrid_nk())
            .with_prologue(prologue)
            .with_s(dh_keys)
            .with_s_kem(kem_keys),
    )
    .unwrap();
    assert!(alice.is_initiator() && alice.is_write_turn());
    assert!(!bob.is_initiator() && !bob.is_write_turn());
    verify_handshake(alice, bob);
}

#[test]
fn handshake_builders_preserve_constructor_errors() {
    use clatter::error::HandshakeError;

    type Nq = NqHandshake<X25519, ChaChaPoly, Sha256>;
    type Pq =
        PqHandshake<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512, ChaChaPoly, Sha256>;
    assert!(matches!(
        Nq::new_with_params(NqHandshakeParams::new_initiator(noise_pqnn())),
        Err(HandshakeError::InvalidPattern(..))
    ));
    assert!(matches!(
        Nq::new_with_params(NqHandshakeParams::new_responder(noise_nk())),
        Err(HandshakeError::MissingMaterial)
    ));
    assert!(matches!(
        Pq::new_with_params(PqHandshakeParams::new_responder(noise_nn())),
        Err(HandshakeError::InvalidPattern(..))
    ));
    assert!(matches!(
        Pq::new_with_params(PqHandshakeParams::new_initiator(noise_pqnk())),
        Err(HandshakeError::MissingMaterial)
    ));
}

#[test]
fn handshake_builders_interoperate_with_legacy_constructors() {
    type Nq = NqHandshake<X25519, ChaChaPoly, Sha256>;
    type Pq =
        PqHandshake<rust_crypto_ml_kem::MlKem512, rust_crypto_ml_kem::MlKem512, ChaChaPoly, Sha256>;

    let alice = Nq::new_with_params(
        NqHandshakeParams::new_initiator(noise_nn()).with_e(X25519::genkey().unwrap()),
    )
    .unwrap();
    let bob = Nq::new(noise_nn(), &[], false, None, None, None, None).unwrap();
    verify_handshake(alice, bob);

    let alice = Pq::new(noise_pqnn(), &[], true, None, None, None, None).unwrap();
    let bob = Pq::new_with_params(PqHandshakeParams::new_responder(noise_pqnn())).unwrap();
    verify_handshake(alice, bob);
}

#[test]
fn smoke_nq_handshakes() {
    let handshakes = nq_handshake_patterns();

    for pattern in handshakes {
        nq_handshake::<X25519, ChaChaPoly, Sha512>(pattern.clone());
        nq_handshake::<X25519, ChaChaPoly, Sha256>(pattern.clone());
        nq_handshake::<X25519, ChaChaPoly, Blake2b>(pattern.clone());
        nq_handshake::<X25519, ChaChaPoly, Blake2s>(pattern.clone());

        nq_handshake::<X25519, AesGcm, Sha512>(pattern.clone());
        nq_handshake::<X25519, AesGcm, Sha256>(pattern.clone());
        nq_handshake::<X25519, AesGcm, Blake2b>(pattern.clone());
        nq_handshake::<X25519, AesGcm, Blake2s>(pattern.clone());
    }
}

#[test]
fn smoke_x448_handshakes() {
    for pattern in nq_handshake_patterns() {
        nq_handshake::<X448, ChaChaPoly, Sha256>(pattern);
    }
    for pattern in hybrid_handshake_patterns() {
        hybrid_handshake::<
            X448,
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            ChaChaPoly,
            Sha256,
        >(pattern);
    }
    dual_layer_handshakes::<
        rust_crypto_ml_kem::MlKem512,
        rust_crypto_ml_kem::MlKem512,
        X448,
        ChaChaPoly,
        Sha256,
    >(noise_xx(), noise_pqxx());
}

#[test]
fn smoke_nist_handshakes() {
    fn check<D: Dh>() {
        nq_handshake::<D, ChaChaPoly, Sha256>(noise_xx());
        hybrid_handshake::<
            D,
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            ChaChaPoly,
            Sha256,
        >(noise_hybrid_xx());
        dual_layer_handshakes::<
            rust_crypto_ml_kem::MlKem512,
            rust_crypto_ml_kem::MlKem512,
            D,
            ChaChaPoly,
            Sha256,
        >(noise_xx(), noise_pqxx());
    }
    check::<P256>();
    check::<P256C>();
    check::<P384>();
    check::<P384C>();
    check::<P521>();
    check::<P521C>();
}

#[test]
fn smoke_pq_handshakes() {
    let handshakes = pq_handshake_patterns();

    fn cipher_hash_combos<EKEM: Kem, SKEM: Kem>(pattern: HandshakePattern) {
        pq_handshake::<EKEM, SKEM, ChaChaPoly, Blake2b>(pattern.clone());
        pq_handshake::<EKEM, SKEM, ChaChaPoly, Blake2s>(pattern.clone());
        pq_handshake::<EKEM, SKEM, ChaChaPoly, Sha256>(pattern.clone());
        pq_handshake::<EKEM, SKEM, ChaChaPoly, Sha512>(pattern.clone());

        pq_handshake::<EKEM, SKEM, AesGcm, Blake2b>(pattern.clone());
        pq_handshake::<EKEM, SKEM, AesGcm, Blake2s>(pattern.clone());
        pq_handshake::<EKEM, SKEM, AesGcm, Sha256>(pattern.clone());
        pq_handshake::<EKEM, SKEM, AesGcm, Sha512>(pattern.clone());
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
fn smoke_hybrid_handshakes() {
    let handshakes = hybrid_handshake_patterns();

    fn cipher_hash_combos<DH: Dh, EKEM: Kem, SKEM: Kem>(pattern: HandshakePattern) {
        hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Blake2b>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Blake2s>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Sha256>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, ChaChaPoly, Sha512>(pattern.clone());

        hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Blake2b>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Blake2s>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Sha256>(pattern.clone());
        hybrid_handshake::<DH, EKEM, SKEM, AesGcm, Sha512>(pattern.clone());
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
fn smoke_dual_layer_handshakes() {
    let nq_handshakes = nq_handshake_patterns();
    let pq_handshakes = pq_handshake_patterns();

    fn cipher_hash_combos<EKEM: Kem, SKEM: Kem, DH: Dh>(
        nq_pattern: HandshakePattern,
        pq_pattern: HandshakePattern,
    ) {
        dual_layer_handshakes::<EKEM, SKEM, DH, ChaChaPoly, Blake2b>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, ChaChaPoly, Blake2s>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, ChaChaPoly, Sha256>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, ChaChaPoly, Sha512>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );

        dual_layer_handshakes::<EKEM, SKEM, DH, AesGcm, Blake2b>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, AesGcm, Blake2s>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, AesGcm, Sha256>(
            nq_pattern.clone(),
            pq_pattern.clone(),
        );
        dual_layer_handshakes::<EKEM, SKEM, DH, AesGcm, Sha512>(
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

fn dual_layer_handshakes<EKEM: Kem, SKEM: Kem, DH: Dh, C: Cipher, H: Hash>(
    nq_pattern: HandshakePattern,
    pq_pattern: HandshakePattern,
) {
    // -- Prepare NQ handshake --

    // Generate static keys
    let alice_s = DH::genkey().unwrap();
    let alice_s_pub = alice_s.public.clone();
    let bob_s = DH::genkey().unwrap();
    let bob_s_pub = bob_s.public.clone();

    let mut alice_nq = NqHandshake::<DH, C, H>::new(
        nq_pattern.clone(),
        b"Spinning round and round",
        true,
        Some(alice_s),
        None,
        Some(bob_s_pub),
        None,
    )
    .unwrap();

    let mut bob_nq = NqHandshake::<DH, C, H>::new(
        nq_pattern,
        b"Spinning round and round",
        false,
        Some(bob_s),
        None,
        Some(alice_s_pub),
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
    let alice_keys = SKEM::genkey().unwrap();
    let alice_pub = alice_keys.public.clone();
    let bob_keys = SKEM::genkey().unwrap();
    let bob_pub = bob_keys.public.clone();

    let mut alice_pq = PqHandshake::<EKEM, SKEM, C, H>::new(
        pq_pattern.clone(),
        b"Stumbling all around",
        true,
        Some(alice_keys),
        None,
        Some(bob_pub),
        None,
    )
    .unwrap();

    let mut bob_pq = PqHandshake::<EKEM, SKEM, C, H>::new(
        pq_pattern,
        b"Stumbling all around",
        false,
        Some(bob_keys),
        None,
        Some(alice_pub),
        None,
    )
    .unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice_pq.push_psk(psk);
        bob_pq.push_psk(psk);
    }

    // -- Prepare and verify dual layer handshakes --
    let alice = DualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(
        alice_nq.clone(),
        alice_pq.clone(),
    );
    let bob =
        DualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(bob_nq.clone(), bob_pq.clone());
    verify_handshake(alice, bob);

    let alice = HybridDualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(
        alice_nq.clone(),
        alice_pq.clone(),
    );
    let bob = HybridDualLayerHandshake::<_, _, _, _, TEST_MESSAGE_BUF_LEN>::new(
        bob_nq.clone(),
        bob_pq.clone(),
    );
    verify_handshake(alice, bob);
}

fn nq_handshake<DH: Dh, C: Cipher, H: Hash>(pattern: HandshakePattern) {
    // Generate static keys
    let alice_s = DH::genkey().unwrap();
    let alice_s_pub = alice_s.public.clone();
    let bob_s = DH::genkey().unwrap();
    let bob_s_pub = bob_s.public.clone();

    let alice_params = NqHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Spinning round and round")
        .with_s(alice_s)
        .with_rs(bob_s_pub);
    let mut alice = NqHandshake::<DH, C, H>::new_with_params(alice_params).unwrap();

    let bob_params = NqHandshakeParams::new(pattern, false)
        .with_prologue(b"Spinning round and round")
        .with_s(bob_s)
        .with_rs(alice_s_pub);
    let mut bob = NqHandshake::<DH, C, H>::new_with_params(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}

fn pq_handshake<EKEM: Kem, SKEM: Kem, C: Cipher, H: Hash>(pattern: HandshakePattern) {
    // Generate static keys
    let alice_keys = SKEM::genkey().unwrap();
    let alice_pub = alice_keys.public.clone();
    let bob_keys = SKEM::genkey().unwrap();
    let bob_pub = bob_keys.public.clone();

    let alice_params = PqHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Stumbling all around")
        .with_s(alice_keys)
        .with_rs(bob_pub);
    let mut alice = PqHandshake::<EKEM, SKEM, C, H>::new_with_params(alice_params).unwrap();

    let bob_params = PqHandshakeParams::new(pattern, false)
        .with_prologue(b"Stumbling all around")
        .with_s(bob_keys)
        .with_rs(alice_pub);
    let mut bob = PqHandshake::<EKEM, SKEM, C, H>::new_with_params(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}

fn hybrid_handshake<DH: Dh, EKEM: Kem, SKEM: Kem, C: Cipher, H: Hash>(pattern: HandshakePattern) {
    // Generate static keys
    let alice_dh_keys = DH::genkey().unwrap();
    let alice_dh_pub = alice_dh_keys.public.clone();
    let bob_dh_keys = DH::genkey().unwrap();
    let bob_dh_pub = bob_dh_keys.public.clone();

    let alice_kem_keys = SKEM::genkey().unwrap();
    let alice_kem_pub = alice_kem_keys.public.clone();
    let bob_kem_keys = SKEM::genkey().unwrap();
    let bob_kem_pub = bob_kem_keys.public.clone();

    let alice_params = HybridHandshakeParams::new(pattern.clone(), true)
        .with_prologue(b"Stumbling all around")
        .with_s(alice_dh_keys)
        .with_rs(bob_dh_pub)
        .with_s_kem(alice_kem_keys)
        .with_rs_kem(bob_kem_pub);

    let mut alice = HybridHandshake::<DH, EKEM, SKEM, C, H>::new(alice_params).unwrap();

    let bob_params = HybridHandshakeParams::new(pattern.clone(), false)
        .with_prologue(b"Stumbling all around")
        .with_s(bob_dh_keys)
        .with_rs(alice_dh_pub)
        .with_s_kem(bob_kem_keys)
        .with_rs_kem(alice_kem_pub);

    let mut bob = HybridHandshake::<DH, EKEM, SKEM, C, H>::new(bob_params).unwrap();

    // Push PSKs every time. No harm done if the pattern doesn't use those.
    for psk in PSKS {
        alice.push_psk(psk);
        bob.push_psk(psk);
    }

    verify_handshake(alice, bob);
}
