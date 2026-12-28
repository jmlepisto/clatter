use clatter::bytearray::{ByteArray, SensitiveByteArray};
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::hash::Sha256;
use clatter::crypto::hazmat::X448;
use clatter::error::{DhError, HandshakeError};
use clatter::handshakepattern::noise_nn;
use clatter::traits::Dh;
use clatter::{Handshaker, NqHandshake};

fn hex56(s: &str) -> [u8; 56] {
    assert_eq!(s.len(), 112);
    core::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn rfc7748_key_agreement() {
    let alice = SensitiveByteArray::new(hex56(concat!(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d",
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
    )));
    let bob = SensitiveByteArray::new(hex56(concat!(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d",
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
    )));
    let alice_public = hex56(concat!(
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c",
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
    ));
    let bob_public = hex56(concat!(
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430",
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
    ));
    let expected = hex56(concat!(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b",
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
    ));

    assert_eq!(X448::pubkey(&alice), alice_public);
    assert_eq!(X448::pubkey(&bob), bob_public);
    assert_eq!(X448::dh(&alice, &bob_public).unwrap().as_slice(), expected);
    assert_eq!(X448::dh(&bob, &alice_public).unwrap().as_slice(), expected);
}

#[test]
fn generated_keys_agree() {
    let alice = X448::genkey().unwrap();
    let bob = X448::genkey().unwrap();
    assert_eq!(X448::pubkey(&alice.secret), alice.public);
    assert_eq!(X448::pubkey(&bob.secret), bob.public);
    assert_eq!(
        X448::dh(&alice.secret, &bob.public).unwrap(),
        X448::dh(&bob.secret, &alice.public).unwrap()
    );
}

#[test]
fn rejects_low_order_keys_including_noncanonical_encodings() {
    let secret = SensitiveByteArray::new([42; 56]);
    let mut one = [0; 56];
    one[0] = 1;
    let mut p = [0xff; 56];
    p[28] = 0xfe;
    let mut p_minus_one = p;
    p_minus_one[0] = 0xfe;
    let mut p_plus_one = [0xff; 56];
    p_plus_one[..28].fill(0);

    for public in [[0; 56], one, p_minus_one, p, p_plus_one] {
        assert!(matches!(
            X448::dh(&secret, &public),
            Err(DhError::InvalidPublicKey)
        ));
    }

    let mut basepoint = [0; 56];
    basepoint[0] = 5;
    let mut noncanonical = p_plus_one;
    noncanonical[0] = 4;
    assert_eq!(
        X448::dh(&secret, &basepoint).unwrap(),
        X448::dh(&secret, &noncanonical).unwrap()
    );
}

#[test]
fn invalid_key_disables_handshake() {
    let mut responder = NqHandshake::<X448, ChaChaPoly, Sha256>::new(
        noise_nn(),
        &[],
        false,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let mut out = [0; 256];
    responder.read_message(&[0; 56], &mut out).unwrap();
    assert!(matches!(
        responder.write_message(&[], &mut out),
        Err(HandshakeError::Dh(DhError::InvalidPublicKey))
    ));
    assert!(matches!(
        responder.write_message(&[], &mut out),
        Err(HandshakeError::ErrorState)
    ));
}
