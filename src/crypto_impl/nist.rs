use zeroize::Zeroizing;

use crate::KeyPair;
use crate::bytearray::{ByteArray, SensitiveByteArray};
use crate::error::{DhError, DhResult};
use crate::traits::{CryptoComponent, Dh, Rng};

macro_rules! nist_dh {
    ($curve:ident, $name:ident, $protocol:literal, $secret_len:literal, $public_len:literal, $compressed:literal) => {
        #[doc = concat!($protocol, " ECDH implementation.")]
        ///
        /// # Panics
        ///
        /// `Dh::pubkey` panics if the private scalar is zero or out of range.
        #[derive(Clone)]
        pub struct $name;

        impl CryptoComponent for $name {
            fn name() -> &'static str {
                $protocol
            }
        }

        impl Dh for $name {
            type PrivateKey = SensitiveByteArray<[u8; $secret_len]>;
            type PubKey = [u8; $public_len];
            type Output = SensitiveByteArray<[u8; $secret_len]>;

            fn genkey_rng<R: Rng>(
                rng: &mut R,
            ) -> DhResult<KeyPair<Self::PubKey, Self::PrivateKey>> {
                use $curve::elliptic_curve::Generate;
                use $curve::elliptic_curve::sec1::ToSec1Point;

                let secret = loop {
                    let candidate = $curve::SecretKey::generate_from_rng(rng);
                    let bytes = Zeroizing::new(candidate.to_bytes());
                    if let Ok(secret) = $curve::SecretKey::from_slice(bytes.as_slice()) {
                        break secret;
                    }
                };
                let public = secret.public_key().to_sec1_point($compressed);
                let bytes = Zeroizing::new(secret.to_bytes());
                Ok(KeyPair {
                    public: Self::PubKey::from_slice(public.as_bytes()),
                    secret: Self::PrivateKey::from_slice(bytes.as_slice()),
                })
            }

            fn pubkey(k: &Self::PrivateKey) -> Self::PubKey {
                use $curve::elliptic_curve::sec1::ToSec1Point;

                let secret =
                    $curve::SecretKey::from_slice(k.as_slice()).expect("invalid private key");
                let public = secret.public_key().to_sec1_point($compressed);
                Self::PubKey::from_slice(public.as_bytes())
            }

            fn dh(k: &Self::PrivateKey, pk: &Self::PubKey) -> DhResult<Self::Output> {
                let secret = $curve::SecretKey::from_slice(k.as_slice())
                    .map_err(|_| DhError::InvalidPrivateKey)?;
                let valid_prefix = if $compressed {
                    pk[0] == 2 || pk[0] == 3
                } else {
                    pk[0] == 4
                };
                if !valid_prefix {
                    return Err(DhError::InvalidPublicKey);
                }
                let public = $curve::PublicKey::from_sec1_bytes(pk)
                    .map_err(|_| DhError::InvalidPublicKey)?;
                let shared = secret.diffie_hellman(&public);
                Ok(Self::Output::from_slice(
                    shared.raw_secret_bytes().as_slice(),
                ))
            }
        }
    };
}

#[cfg(feature = "use-p256")]
nist_dh!(p256, P256, "P256", 32, 65, false);
#[cfg(feature = "use-p256")]
nist_dh!(p256, P256C, "P256C", 32, 33, true);
#[cfg(feature = "use-p384")]
nist_dh!(p384, P384, "P384", 48, 97, false);
#[cfg(feature = "use-p384")]
nist_dh!(p384, P384C, "P384C", 48, 49, true);
#[cfg(feature = "use-p521")]
nist_dh!(p521, P521, "P521", 66, 133, false);
#[cfg(feature = "use-p521")]
nist_dh!(p521, P521C, "P521C", 66, 67, true);
