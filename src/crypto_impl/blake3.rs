use zeroize::{Zeroize, Zeroizing};

use crate::bytearray::{ByteArray, SensitiveByteArray};
use crate::traits::{CryptoComponent, Hash};

/// BLAKE3 hash implementation
#[derive(Default, Clone)]
pub struct Blake3(blake3::Hasher);

impl Drop for Blake3 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl CryptoComponent for Blake3 {
    fn name() -> &'static str {
        "BLAKE3"
    }
}

impl Hash for Blake3 {
    type Block = SensitiveByteArray<[u8; 64]>;
    type Output = SensitiveByteArray<[u8; 32]>;

    fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn result(self) -> Self::Output {
        let digest = Zeroizing::new(self.0.finalize());
        Self::Output::from_slice(digest.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<<Blake3 as Hash>::Block>();
    }

    #[test]
    fn known_vectors_and_streaming() {
        assert!(core::mem::needs_drop::<Blake3>());
        assert_eq!(Blake3::name(), "BLAKE3");
        assert_eq!(Blake3::block_len(), 64);
        assert_eq!(Blake3::hash_len(), 32);
        assert_eq!(
            Blake3::hash(b"").as_slice(),
            &[
                0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
                0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
                0xe4, 0x1f, 0x32, 0x62,
            ]
        );
        let mut hash = Blake3::default();
        hash.input(b"a");
        hash.input(b"bc");
        assert_eq!(
            hash.result().as_slice(),
            &[
                0x64, 0x37, 0xb3, 0xac, 0x38, 0x46, 0x51, 0x33, 0xff, 0xb6, 0x3b, 0x75, 0x27, 0x3a,
                0x8d, 0xb5, 0x48, 0xc5, 0x58, 0x46, 0x5d, 0x79, 0xdb, 0x03, 0xfd, 0x35, 0x9c, 0x6c,
                0xd5, 0xbd, 0x9d, 0x85,
            ]
        );

        let data = [42; 2049];
        let mut hash = Blake3::default();
        for chunk in data.chunks(73) {
            hash.input(chunk);
        }
        assert_eq!(hash.result().as_slice(), blake3::hash(&data).as_bytes());
    }
}
