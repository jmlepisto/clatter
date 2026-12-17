use subtle::ConstantTimeEq;
use x448::{PublicKey, StaticSecret};

use crate::KeyPair;
use crate::bytearray::{ByteArray, SensitiveByteArray};
use crate::error::{DhError, DhResult};
use crate::traits::{CryptoComponent, Dh, Rng};

/// X448 DH implementation.
///
/// Key agreement rejects low-order public keys.
#[derive(Clone)]
pub struct X448;

impl CryptoComponent for X448 {
    fn name() -> &'static str {
        "448"
    }
}

impl Dh for X448 {
    type PrivateKey = SensitiveByteArray<[u8; 56]>;
    type PubKey = [u8; 56];
    type Output = SensitiveByteArray<[u8; 56]>;

    fn genkey_rng<R: Rng>(rng: &mut R) -> DhResult<KeyPair<Self::PubKey, Self::PrivateKey>> {
        let secret = StaticSecret::random_from_rng(rng);
        let public = PublicKey::from(&secret);
        Ok(KeyPair {
            public: Self::PubKey::from_slice(public.as_bytes()),
            secret: Self::PrivateKey::from_slice(secret.as_bytes()),
        })
    }

    fn pubkey(k: &Self::PrivateKey) -> Self::PubKey {
        let public = PublicKey::from(&StaticSecret::from(**k));
        Self::PubKey::from_slice(public.as_bytes())
    }

    fn dh(k: &Self::PrivateKey, pk: &Self::PubKey) -> DhResult<Self::Output> {
        let public = PublicKey::from_bytes(pk).ok_or(DhError::InvalidPublicKey)?;
        let secret = StaticSecret::from(**k);
        let shared = secret.diffie_hellman(&public);
        if bool::from(shared.as_bytes().ct_eq(&[0; 56])) {
            return Err(DhError::InvalidPublicKey);
        }
        Ok(Self::Output::from_slice(shared.as_bytes()))
    }
}
