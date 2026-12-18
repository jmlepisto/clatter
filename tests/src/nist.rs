use clatter::bytearray::ByteArray;
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::{P256, P256C, P384, P384C, P521, P521C};
use clatter::crypto::hash::Sha256;
use clatter::error::{DhError, HandshakeError};
use clatter::handshakepattern::noise_nn;
use clatter::traits::Dh;
use clatter::{Handshaker, NqHandshake};
use core::convert::Infallible;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector<D: Dh>(
    private: &str,
    x: &str,
    y: &str,
    peer_x: &str,
    peer_y: &str,
    shared: &str,
    compressed: bool,
) {
    let secret = D::PrivateKey::from_slice(&hex(private));
    let point = |x: &str, y: &str| {
        let x = hex(x);
        let y = hex(y);
        let mut bytes = vec![if compressed {
            2 + (y[y.len() - 1] & 1)
        } else {
            4
        }];
        bytes.extend(x);
        if !compressed {
            bytes.extend(y);
        }
        D::PubKey::from_slice(&bytes)
    };
    assert_eq!(D::pubkey(&secret), point(x, y));
    assert_eq!(
        D::dh(&secret, &point(peer_x, peer_y)).unwrap().as_slice(),
        hex(shared)
    );
}

// RFC 5903 sections 8.1-8.3.
#[test]
fn rfc5903_vectors() {
    macro_rules! both {
        ($a:ty, $b:ty, $($v:expr),+) => {
            vector::<$a>($($v),+, false);
            vector::<$b>($($v),+, true);
        };
    }
    both!(
        P256,
        P256C,
        "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
        "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
        "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
        "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
        "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
        "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"
    );
    both!(P384, P384C,
        "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194",
        "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA",
        "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
        "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571",
        "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
        "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746"
    );
    both!(P521, P521C,
        "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A095AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D4A52",
        "0015417E84DBF28C0AD3C278713349DC7DF153C897A1891BD98BAB4357C9ECBEE1E3BF42E00B8E380AEAE57C2D107564941885942AF5A7F4601723C4195D176CED3E",
        "017CAE20B6641D2EEB695786D8C946146239D099E18E1D5A514C739D7CB4A10AD8A788015AC405D7799DC75E7B7D5B6CF2261A6A7F1507438BF01BEB6CA3926F9582",
        "00D0B3975AC4B799F5BEA16D5E13E9AF971D5E9B984C9F39728B5E5739735A219B97C356436ADC6E95BB0352F6BE64A6C2912D4EF2D0433CED2B6171640012D9460F",
        "015C68226383956E3BD066E797B623C27CE0EAC2F551A10C2C724D9852077B87220B6536C5C408A1D2AEBB8E86D678AE49CB57091F4732296579AB44FCD17F0FC56A",
        "01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3DDEA"
    );
}

fn validate<D: Dh>() {
    let alice = D::genkey().unwrap();
    let bob = D::genkey().unwrap();
    assert_eq!(D::pubkey(&alice.secret), alice.public);
    assert_eq!(
        D::dh(&alice.secret, &bob.public).unwrap(),
        D::dh(&bob.secret, &alice.public).unwrap()
    );
    for bad in [D::PrivateKey::new_zero(), D::PrivateKey::new_with(0xff)] {
        assert!(matches!(
            D::dh(&bad, &bob.public),
            Err(DhError::InvalidPrivateKey)
        ));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| D::pubkey(&bad))).is_err()
        );
    }
    for prefix in [0, 5, 6, 7] {
        let mut bad = bob.public.clone();
        bad.as_mut()[0] = prefix;
        assert!(matches!(
            D::dh(&alice.secret, &bad),
            Err(DhError::InvalidPublicKey)
        ));
    }
    let mut bad = D::PubKey::new_with(0xff);
    bad.as_mut()[0] = bob.public.as_slice()[0];
    assert!(matches!(
        D::dh(&alice.secret, &bad),
        Err(DhError::InvalidPublicKey)
    ));
    let mut bad = D::PubKey::new_zero();
    bad.as_mut()[0] = if bob.public.as_slice()[0] == 4 { 4 } else { 5 };
    assert!(matches!(
        D::dh(&alice.secret, &bad),
        Err(DhError::InvalidPublicKey)
    ));
}

#[test]
fn key_validation() {
    validate::<P256>();
    validate::<P256C>();
    validate::<P384>();
    validate::<P384C>();
    validate::<P521>();
    validate::<P521C>();
}

fn scalar_boundary<D: Dh>(order: &str) {
    let order = hex(order);
    let order = &order[order.len() - D::PrivateKey::len()..];
    let at_order = D::PrivateKey::from_slice(order);
    let mut below_order = at_order.clone();
    *below_order.as_mut().last_mut().unwrap() -= 1;
    let public = D::pubkey(&below_order);
    assert!(D::dh(&below_order, &public).is_ok());
    assert!(matches!(
        D::dh(&at_order, &public),
        Err(DhError::InvalidPrivateKey)
    ));
}

#[test]
fn scalar_order_boundaries() {
    let p256 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    let p384 = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    let p521 = "00000000000001fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
    scalar_boundary::<P256>(p256);
    scalar_boundary::<P256C>(p256);
    scalar_boundary::<P384>(p384);
    scalar_boundary::<P384C>(p384);
    scalar_boundary::<P521>(p521);
    scalar_boundary::<P521C>(p521);
}

#[derive(Clone, Default)]
struct ZeroThenOne(bool);

impl clatter::rand_core::TryRng for ZeroThenOne {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        out.fill(0);
        if self.0 {
            out[0] = 1;
        }
        self.0 = true;
        Ok(())
    }
}
impl clatter::rand_core::TryCryptoRng for ZeroThenOne {}

#[test]
fn retries_zero_generated_scalar() {
    fn check<D: Dh>() {
        let pair = D::genkey_rng(&mut ZeroThenOne::default()).unwrap();
        assert_eq!(pair.secret.as_slice().last(), Some(&1));
        assert_eq!(D::pubkey(&pair.secret), pair.public);
    }
    check::<P256>();
    check::<P256C>();
    check::<P384>();
    check::<P384C>();
    check::<P521>();
    check::<P521C>();
}

fn invalid_handshake<D: Dh>() {
    let mut responder =
        NqHandshake::<D, ChaChaPoly, Sha256>::new(noise_nn(), &[], false, None, None, None, None)
            .unwrap();
    let mut out = [0; 512];
    responder
        .read_message(&vec![0; D::PubKey::len()], &mut out)
        .unwrap();
    assert!(matches!(
        responder.write_message(&[], &mut out),
        Err(HandshakeError::Dh(DhError::InvalidPublicKey))
    ));
    assert!(matches!(
        responder.write_message(&[], &mut out),
        Err(HandshakeError::ErrorState)
    ));
}

#[test]
fn handshake_rejects_invalid_points() {
    invalid_handshake::<P256>();
    invalid_handshake::<P256C>();
    invalid_handshake::<P384>();
    invalid_handshake::<P384C>();
    invalid_handshake::<P521>();
    invalid_handshake::<P521C>();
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

#[test]
fn mismatched_encodings_fail() {
    fn check<U: Dh, C: Dh>(uncompressed: &str, compressed: &str) {
        let mut initiator = NqHandshake::<U, ChaChaPoly, Sha256>::new(
            noise_nn(),
            &[],
            true,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let mut responder = NqHandshake::<C, ChaChaPoly, Sha256>::new(
            noise_nn(),
            &[],
            false,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            initiator.get_name().as_str(),
            format!("Noise_NN_{uncompressed}_ChaChaPoly_SHA256")
        );
        assert_eq!(
            responder.get_name().as_str(),
            format!("Noise_NN_{compressed}_ChaChaPoly_SHA256")
        );
        assert_ne!(initiator.get_name(), responder.get_name());
        let mut msg = [0; 512];
        let mut out = [0; 512];
        let n = initiator.write_message(&[], &mut msg).unwrap();
        assert_eq!(n, U::PubKey::len());
        responder.read_message(&msg[..n], &mut out).unwrap();
        assert!(matches!(
            responder.write_message(&[], &mut out),
            Err(HandshakeError::Dh(DhError::InvalidPublicKey))
        ));
    }
    check::<P256, P256C>("P256", "P256C");
    check::<P384, P384C>("P384", "P384C");
    check::<P521, P521C>("P521", "P521C");
}
