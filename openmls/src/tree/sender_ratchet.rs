//! ### Don't Panic!
//!
//! Functions in this module should never panic. However, if there is a bug in
//! the implementation, a function will return an unrecoverable `LibraryError`.
//! This means that some functions that are not expected to fail and throw an
//! error, will still return a `Result` since they may throw a `LibraryError`.

use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::VecDeque;

use openmls_traits::types::Ciphersuite;

use crate::ciphersuite::{AeadNonce, *};
use crate::tree::secret_tree::*;

use super::*;

/// The generation of a given [`SenderRatchet`].
pub(crate) type Generation = u32;
/// Stores the configuration parameters for `DecryptionRatchet`s.
///
/// **Parameters**
///
/// - out_of_order_tolerance:
///   This parameter defines a window for which decryption secrets are kept.
///   This is useful in case the DS cannot guarantee that all application messages have total order within an epoch.
///   Use this carefully, since keeping decryption secrets affects forward secrecy within an epoch.
///   The default value is 5.
/// - maximum_forward_distance:
///   This parameter defines how many incoming messages can be skipped. This is useful if the DS
///   drops application messages. The default value is 1000.
/// - past_secret_ttl_ms:
///   For how many milliseconds a decryption secret within the window is kept
///   after it was derived, by the clock of `OpenMlsCrypto::now_ms()`. It
///   trades forward secrecy within an epoch for being able to decrypt a
///   message more than once.
///
///   * `0` (the default): a secret is deleted when it is used, as in
///     RFC 9420, and the secret of a skipped generation is kept until it
///     is. The same holds whenever the provider has no clock
///     (`now_ms() == 0`), so that a missing clock never keeps a used
///     secret.
///   * `u64::MAX`: no secret is deleted for its age.
///   * any other value: a secret is handed out as a copy as often as it is
///     asked for, and deleted once it is older than the TTL, used or not.
///     Until then a replayed message decrypts again: telling replays apart
///     is up to the application. An expired secret is deleted when its
///     ratchet is next used, or by `MlsGroup::prune_message_secrets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderRatchetConfiguration {
    out_of_order_tolerance: Generation,
    maximum_forward_distance: Generation,
    /// Defaulted so that a configuration serialised without the field
    /// still deserialises.
    #[serde(default)]
    past_secret_ttl_ms: u64,
}

impl SenderRatchetConfiguration {
    /// Create a new configuration, with a `past_secret_ttl_ms` of 0.
    pub fn new(out_of_order_tolerance: Generation, maximum_forward_distance: Generation) -> Self {
        Self {
            out_of_order_tolerance,
            maximum_forward_distance,
            past_secret_ttl_ms: 0,
        }
    }

    /// Sets `past_secret_ttl_ms`. See [`Self`].
    pub fn with_past_secret_ttl_ms(mut self, past_secret_ttl_ms: u64) -> Self {
        self.past_secret_ttl_ms = past_secret_ttl_ms;
        self
    }

    /// Get a reference to the sender ratchet configuration's out of order tolerance.
    pub fn out_of_order_tolerance(&self) -> Generation {
        self.out_of_order_tolerance
    }

    /// Get a reference to the sender ratchet configuration's maximum forward distance.
    pub fn maximum_forward_distance(&self) -> Generation {
        self.maximum_forward_distance
    }

    /// Get the sender ratchet configuration's `past_secret_ttl_ms`.
    pub fn past_secret_ttl_ms(&self) -> u64 {
        self.past_secret_ttl_ms
    }
}

impl Default for SenderRatchetConfiguration {
    fn default() -> Self {
        Self::new(5, 1000)
    }
}

/// The key material derived from a [`RatchetSecret`] meant for use with a
/// nonce-based symmetric encryption scheme.
pub(crate) type RatchetKeyMaterial = (AeadKey, AeadNonce);

/// A ratchet that can output key material either for encryption
/// ([`EncryptionRatchet`](SenderRatchet)) or decryption
/// ([`DecryptionRatchet`]). A [`DecryptionRatchet`] can be configured with an
/// `out_of_order_tolerance` and a `maximum_forward_distance` (see
/// [`SenderRatchetConfiguration`]) while an Encryption Ratchet never keeps past
/// secrets around.
#[derive(Serialize, Deserialize)]
#[cfg_attr(any(feature = "test-utils", test), derive(PartialEq, Clone))]
#[cfg_attr(any(feature = "crypto-debug", test), derive(Debug))]
pub(crate) enum SenderRatchet {
    EncryptionRatchet(RatchetSecret),
    DecryptionRatchet(DecryptionRatchet),
}

impl SenderRatchet {
    /// Turn a ratchet this state could send from into one to receive on,
    /// from the generation it has reached: the state was copied from a
    /// sibling device, which goes on sending from the ratchet.
    pub(crate) fn receive(&mut self) {
        if let SenderRatchet::EncryptionRatchet(ratchet) = self {
            *self = SenderRatchet::DecryptionRatchet(DecryptionRatchet {
                past_secrets: VecDeque::new(),
                ratchet_head: RatchetSecret {
                    secret: ratchet.secret.clone(),
                    generation: ratchet.generation,
                },
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn generation(&self) -> Generation {
        match self {
            SenderRatchet::EncryptionRatchet(enc_ratchet) => enc_ratchet.generation(),
            SenderRatchet::DecryptionRatchet(dec_ratchet) => dec_ratchet.generation(),
        }
    }
}

/// The core of both types of [`SenderRatchet`]. It contains the current head of
/// the ratchet chain, as well as its current [`Generation`]. It can be
/// initialized with a given secret and then ratcheted forward, outputting
/// [`RatchetKeyMaterial`] and increasing its [`Generation`] each time.
#[derive(Debug, Serialize, Deserialize, Default)]
#[cfg_attr(any(feature = "test-utils", test), derive(PartialEq, Clone))]
pub(crate) struct RatchetSecret {
    secret: Secret,
    generation: Generation,
}

impl RatchetSecret {
    /// Create an initial [`RatchetSecret`] with `generation = 0` from the given
    /// [`Secret`].
    pub(crate) fn initial_ratchet_secret(secret: Secret) -> Self {
        Self {
            secret,
            generation: 0,
        }
    }

    /// Return the generation of this [`RatchetSecret`].
    pub(crate) fn generation(&self) -> Generation {
        self.generation
    }

    /// Consume this [`RatchetSecret`] to derive a pair of [`RatchetSecrets`],
    /// as well as the [`RatchetSecret`] of the next generation and return both.
    pub(crate) fn ratchet_forward(
        &mut self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
    ) -> Result<(Generation, RatchetKeyMaterial), SecretTreeError> {
        log::trace!("Ratcheting forward in generation {}.", self.generation);
        log_crypto!(trace, "    with secret {:x?}", self.secret);

        // Check if the generation is getting too large.
        if self.generation == u32::MAX {
            return Err(SecretTreeError::RatchetTooLong);
        }
        let nonce = derive_tree_secret(
            ciphersuite,
            &self.secret,
            "nonce",
            self.generation,
            ciphersuite.aead_nonce_length(),
            crypto,
        )?;
        let key = derive_tree_secret(
            ciphersuite,
            &self.secret,
            "key",
            self.generation,
            ciphersuite.aead_key_length(),
            crypto,
        )?;
        self.secret = derive_tree_secret(
            ciphersuite,
            &self.secret,
            "secret",
            self.generation,
            ciphersuite.hash_length(),
            crypto,
        )?;
        let generation = self.generation;
        self.generation += 1;
        Ok((
            generation,
            (
                AeadKey::from_secret(key, ciphersuite),
                AeadNonce::from_secret(nonce),
            ),
        ))
    }

    #[cfg(test)]
    pub(crate) fn set_generation(&mut self, generation: Generation) {
        self.generation = generation
    }
}

/// [`SenderRatchet`] used to derive key material for decryption. It keeps
/// the [`RatchetKeyMaterial`] of past generations for as long as the
/// `out_of_order_tolerance` and `past_secret_ttl_ms` of the given
/// [`SenderRatchetConfiguration`] allow, and ratchets forward by at most its
/// `maximum_forward_distance`.
#[derive(Serialize, Deserialize)]
#[cfg_attr(any(feature = "test-utils", test), derive(PartialEq, Clone))]
#[cfg_attr(any(feature = "crypto-debug", test), derive(Debug))]
pub struct DecryptionRatchet {
    /// Front = newest (the generation before the ratchet head's), back =
    /// oldest. An entry is the key material and when it was derived
    /// (`now_ms`), or `None` once it has been deleted: on use, or for its
    /// age.
    past_secrets: VecDeque<Option<(RatchetKeyMaterial, u64)>>,
    ratchet_head: RatchetSecret,
}

impl DecryptionRatchet {
    /// Creates e new SenderRatchet
    pub(crate) fn new(secret: Secret) -> Self {
        Self {
            past_secrets: VecDeque::new(),
            ratchet_head: RatchetSecret::initial_ratchet_secret(secret),
        }
    }

    /// Delete the cached secrets that are out of bounds:
    ///
    /// * by age: an entry derived more than `past_secret_ttl_ms` ago
    ///   becomes `None` (it keeps its place: an entry's index is its
    ///   distance from the ratchet head). Not applied with a TTL of
    ///   `u64::MAX`, nor without a TTL or a clock, when secrets are deleted
    ///   on use instead (see [`Self::keeps_used`]);
    /// * by count: the queue is cut to `out_of_order_tolerance` entries.
    ///
    /// Runs whenever this ratchet is used, which for a sender that has gone
    /// quiet is never again: `MlsGroup::prune_message_secrets` runs it for
    /// every ratchet.
    pub(crate) fn prune_past_secrets(
        &mut self,
        configuration: &SenderRatchetConfiguration,
        now_ms: u64,
    ) {
        let ttl_ms = configuration.past_secret_ttl_ms();
        // Age prune (unless disabled or clock unavailable).
        if ttl_ms != u64::MAX && Self::keeps_used(configuration, now_ms) {
            let cutoff = now_ms.saturating_sub(ttl_ms);
            for slot in self.past_secrets.iter_mut() {
                if let Some((_, derived_at_ms)) = slot {
                    if *derived_at_ms < cutoff {
                        *slot = None;
                    }
                }
            }
        }
        // Count cap (always applied, as a memory safety net).
        self.past_secrets
            .truncate(configuration.out_of_order_tolerance() as usize);
    }

    /// Whether a used secret is kept (cloned) until its TTL, rather than
    /// deleted on use: only with a TTL and a clock to enforce it by.
    fn keeps_used(configuration: &SenderRatchetConfiguration, now_ms: u64) -> bool {
        configuration.past_secret_ttl_ms() != 0 && now_ms != 0
    }

    /// Get the generation of the ratchet head.
    pub(crate) fn generation(&self) -> Generation {
        self.ratchet_head.generation()
    }

    #[cfg(test)]
    pub(crate) fn ratchet_secret_mut(&mut self) -> &mut RatchetSecret {
        &mut self.ratchet_head
    }

    /// Gets a secret from the SenderRatchet. Returns an error if the generation
    /// is out of bound.
    ///
    /// With a TTL and a clock the secret is a copy of the cached one, which
    /// stays until it expires (see [`Self::prune_past_secrets`]). Otherwise
    /// it is deleted when used, as in RFC 9420, and asking for it again is
    /// a [`SecretTreeError::SecretReuseError`].
    pub(crate) fn secret_for_decryption(
        &mut self,
        ciphersuite: Ciphersuite,
        crypto: &impl OpenMlsCrypto,
        generation: Generation,
        configuration: &SenderRatchetConfiguration,
    ) -> Result<RatchetKeyMaterial, SecretTreeError> {
        log::debug!("secret_for_decryption");
        let now_ms = crypto.now_ms();
        // If generation is too distant in the future
        if self.generation() < u32::MAX - configuration.maximum_forward_distance()
            && generation > self.generation() + configuration.maximum_forward_distance()
        {
            return Err(SecretTreeError::TooDistantInTheFuture);
        }
        // If generation id too distant in the past
        if generation < self.generation()
            && (self.generation() - generation) > configuration.out_of_order_tolerance()
        {
            log::error!("  Generation is too far in the past (broke out of order tolerance ({}) {generation} < {}).", configuration.out_of_order_tolerance(), self.generation());
            return Err(SecretTreeError::TooDistantInThePast);
        }
        // If generation is the one the ratchet is currently at or in the future
        if generation >= self.generation() {
            // Walk the chain forward as far as necessary, caching each
            // intermediate generation with a derivation timestamp.
            for _ in 0..(generation - self.generation()) {
                let ratchet_secrets = self
                    .ratchet_head
                    .ratchet_forward(crypto, ciphersuite)
                    .map(|(_, key_material)| key_material)?;
                self.past_secrets
                    .push_front(Some((ratchet_secrets, now_ms)));
            }
            // Derive the requested generation. If used secrets are kept,
            // cache a copy of it too, to be asked for again within the TTL.
            let ratchet_secrets = self
                .ratchet_head
                .ratchet_forward(crypto, ciphersuite)
                .map(|(_, key_material)| key_material)?;
            self.past_secrets.push_front(
                Self::keeps_used(configuration, now_ms).then(|| (ratchet_secrets.clone(), now_ms)),
            );
            self.prune_past_secrets(configuration, now_ms);
            Ok(ratchet_secrets)
        } else {
            // If the requested generation is within the window of past secrets,
            // we should get a positive index.
            let window_index = ((self.generation() - generation) as i32) - 1;
            let index = if window_index >= 0 {
                window_index as usize
            } else {
                log::error!("  Generation is too far in the past (not in the window).");
                return Err(SecretTreeError::TooDistantInThePast);
            };
            // Prune by age first: an expired entry is a SecretReuseError,
            // not key material.
            self.prune_past_secrets(configuration, now_ms);
            let slot = self
                .past_secrets
                .get_mut(index)
                .ok_or(SecretTreeError::IndexOutOfBounds)?;
            if Self::keeps_used(configuration, now_ms) {
                slot.as_ref().map(|(material, _)| material.clone())
            } else {
                slot.take().map(|(material, _)| material)
            }
            .ok_or(SecretTreeError::SecretReuseError)
        }
    }
}
