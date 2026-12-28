use zeroize::Zeroize;

use crate::KeyPair;
use crate::bytearray::{ByteArray, SensitiveByteArray};
use crate::cipherstate::CipherStates;
use crate::constants::{MAX_PSKS, PSK_LEN};
use crate::error::{CipherResult, HandshakeError, HandshakeResult, PatternError};
use crate::handshakepattern::{HandshakePattern, Token};
use crate::symmetricstate::SymmetricState;
use crate::traits::{Cipher, Hash, Rng};

pub mod dual_layer;
pub mod hybrid;
pub mod hybrid_dual_layer;
pub mod nq;
pub mod pq;

/// Handshake status
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HandshakeStatus {
    // Our turn to send
    Send,
    // Our turn to receive
    Receive,
    // Handshake ready
    Ready,
    // Handshake error - can't continue
    Error,
}

#[derive(Clone)]
pub(crate) struct HandshakeInternals<C, H, RNG, K, P, EK, EP>
where
    C: Cipher,
    H: Hash,
    RNG: Rng,
    K: ByteArray,
    P: ByteArray,
    EK: ByteArray,
    EP: ByteArray,
{
    symmetricstate: SymmetricState<C, H>,
    s: Option<KeyPair<P, K>>,
    e: Option<KeyPair<EP, EK>>,
    rs: Option<P>,
    re: Option<EP>,
    pattern: HandshakePattern,
    initiator: bool,
    status: HandshakeStatus,
    initiator_pattern_index: usize,
    responder_pattern_index: usize,
    psks: PskStorage,
    rng: RNG,
    psk_applied: bool,
    own_randomness_applied: bool,
}

#[derive(Clone)]
struct PskStorage {
    psks: [Option<SensitiveByteArray<[u8; PSK_LEN]>>; MAX_PSKS],
}

impl PskStorage {
    fn new() -> Self {
        Self {
            psks: core::array::from_fn(|_| None),
        }
    }

    fn push(&mut self, psk: &[u8]) {
        let slot = self
            .psks
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("PSK queue capacity is enforced by the handshake pattern");
        *slot = Some(SensitiveByteArray::from_slice(psk));
    }

    fn pop(&mut self) -> Option<SensitiveByteArray<[u8; PSK_LEN]>> {
        let psk = self.psks[0].take();
        if psk.is_some() {
            for index in 0..MAX_PSKS - 1 {
                self.psks[index] = self.psks[index + 1].take();
            }
        }
        psk
    }

    fn mix_psk<C: Cipher, H: Hash>(
        &mut self,
        symmetricstate: &mut SymmetricState<C, H>,
    ) -> HandshakeResult<()> {
        if let Some(mut psk) = self.pop() {
            symmetricstate.mix_key_and_hash(psk.as_slice());
            psk.zeroize();
            Ok(())
        } else {
            Err(HandshakeError::PskMissing)
        }
    }

    fn clear(&mut self) {
        for slot in &mut self.psks {
            if let Some(mut psk) = slot.take() {
                psk.zeroize();
            }
        }
    }
}

impl Drop for PskStorage {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<C, H, RNG, K, P, EK, EP> Drop for HandshakeInternals<C, H, RNG, K, P, EK, EP>
where
    C: Cipher,
    H: Hash,
    RNG: Rng,
    K: ByteArray,
    P: ByteArray,
    EK: ByteArray,
    EP: ByteArray,
{
    fn drop(&mut self) {
        self.psks.clear();
        self.symmetricstate.zeroize();
    }
}

impl<C, H, RNG, K, P, EK, EP> HandshakeInternals<C, H, RNG, K, P, EK, EP>
where
    C: Cipher,
    H: Hash,
    RNG: Rng,
    K: ByteArray,
    P: ByteArray,
    EK: ByteArray,
    EP: ByteArray,
{
    fn set_error(&mut self) {
        self.status = HandshakeStatus::Error;
        self.symmetricstate.zeroize();
        self.psks.clear();
    }

    fn status(&self) -> HandshakeStatus {
        self.status
    }

    /// Get next message we are about to send or receive
    fn get_next_message(&self) -> HandshakeResult<&[Token]> {
        let message = match (self.initiator, self.status) {
            (true, HandshakeStatus::Send) | (false, HandshakeStatus::Receive) => self
                .pattern
                .get_initiator_pattern(self.initiator_pattern_index),
            (true, HandshakeStatus::Receive) | (false, HandshakeStatus::Send) => self
                .pattern
                .get_responder_pattern(self.responder_pattern_index),
            _ => return Err(HandshakeError::InvalidState),
        };

        Ok(message)
    }

    fn has_key(&self) -> bool {
        self.symmetricstate.has_key()
    }

    /// Check if we have already completed the handshake pattern and if so, update internal state.
    fn update_hs_status(&mut self) {
        if self.initiator_pattern_index == self.pattern.get_initiator_pattern_len()
            && self.responder_pattern_index == self.pattern.get_responder_pattern_len()
        {
            self.status = HandshakeStatus::Ready;
        } else if self.status == HandshakeStatus::Receive {
            self.status = HandshakeStatus::Send
        } else {
            self.status = HandshakeStatus::Receive
        }
    }

    pub(crate) fn is_write_turn(&self) -> bool {
        self.status == HandshakeStatus::Send
    }

    pub(crate) fn get_hash(&self) -> H::Output {
        self.symmetricstate.get_hash()
    }

    pub(crate) fn get_ciphers(&self) -> CipherResult<CipherStates<C>> {
        self.symmetricstate.split()
    }

    fn push_psk(&mut self, psk: &[u8]) {
        self.psks.push(psk);
    }

    fn psk_validity_check(&self) -> HandshakeResult<()> {
        if self.psk_applied && !self.own_randomness_applied {
            Err(PatternError::PskValidityViolation.into())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PskStorage;
    use crate::bytearray::ByteArray;
    use zeroize::Zeroize;

    #[test]
    fn psk_storage_preserves_queue_order_and_zeroizes_consumed_psk() {
        let mut storage = PskStorage::new();
        storage.push(&[1; 32]);
        storage.push(&[2; 32]);

        let mut first = storage.pop().unwrap();
        assert_eq!(first.as_slice(), &[1; 32]);
        first.zeroize();

        let mut second = storage.pop().unwrap();
        assert_eq!(second.as_slice(), &[2; 32]);
        second.zeroize();

        assert!(storage.pop().is_none());
        assert!(storage.psks.iter().all(|slot| slot.is_none()));
    }

    #[test]
    fn psk_storage_drop_and_clear_zeroize_every_slot() {
        let mut storage = PskStorage::new();
        storage.push(&[3; 32]);
        storage.push(&[4; 32]);
        storage.clear();

        assert!(storage.psks.iter().all(|slot| slot.is_none()));

        storage.push(&[5; 32]);
        drop(storage);
    }
}
