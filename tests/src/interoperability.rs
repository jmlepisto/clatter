use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::{P256, X25519};
use clatter::crypto::hash::{Blake3, Sha256};
use clatter::handshakepattern::noise_nn;
use clatter::{Handshaker, NqHandshake};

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
fn p256_snow_interoperability() {
    for clatter_initiates in [true, false] {
        let mut clatter = NqHandshake::<P256, ChaChaPoly, Sha256>::new(
            noise_nn(),
            b"prologue",
            clatter_initiates,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let builder = snow::Builder::new("Noise_NN_P256_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(b"prologue")
            .unwrap();
        let mut snow = if clatter_initiates {
            builder.build_responder().unwrap()
        } else {
            builder.build_initiator().unwrap()
        };
        assert_eq!(
            clatter.get_name().as_str(),
            "Noise_NN_P256_ChaChaPoly_SHA256"
        );
        let mut message = [0; 512];
        let mut payload = [0; 512];
        for i in 0..2 {
            let data = if i == 0 {
                b"first".as_slice()
            } else {
                b"second".as_slice()
            };
            if clatter.is_write_turn() {
                let n = clatter.write_message(data, &mut message).unwrap();
                assert_eq!(n, 65 + data.len() + if i == 1 { 16 } else { 0 });
                let n = snow.read_message(&message[..n], &mut payload).unwrap();
                assert_eq!(&payload[..n], data);
            } else {
                let n = snow.write_message(data, &mut message).unwrap();
                assert_eq!(n, 65 + data.len() + if i == 1 { 16 } else { 0 });
                let n = clatter.read_message(&message[..n], &mut payload).unwrap();
                assert_eq!(&payload[..n], data);
            }
        }
        let expected = snow.get_handshake_hash().to_vec();
        assert_eq!(
            clatter.finalize().unwrap().get_handshake_hash().as_slice(),
            expected
        );
    }
}
