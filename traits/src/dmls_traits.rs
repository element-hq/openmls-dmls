use std::ops::Deref;

use serde::{Deserialize, Serialize};
use tls_codec::{TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize};

use crate::{
    random::OpenMlsRand,
    storage::{StorageProvider, CURRENT_VERSION},
    types::Ciphersuite,
    OpenMlsProvider,
};

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    TlsSize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    Serialize,
    Deserialize,
)]
pub struct DmlsEpoch(pub Vec<u8>);

impl Deref for DmlsEpoch {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DmlsEpoch {
    pub fn random<Rand: OpenMlsRand>(
        rand: &Rand,
        ciphersuite: Ciphersuite,
    ) -> Result<Self, Rand::Error> {
        let epoch = rand.random_vec(ciphersuite.hash_length())?;
        Ok(DmlsEpoch(epoch))
    }
}

pub trait DmlsStorageProvider<const VERSION: u16>: StorageProvider<VERSION> {
    /// Returns the providers epoch.
    fn epoch(&self) -> &DmlsEpoch;

    /// Returns a storage provider that serves group states for the given epoch.
    fn storage_provider_for_epoch(&self, epoch: DmlsEpoch) -> Self;

    /// Clones the data from this provider's epoch to the destination epoch.
    fn clone_epoch_data(&self, destination_epoch: &DmlsEpoch) -> Result<(), Self::Error>;

    /// Deletes the data of this provider's epoch.
    fn delete_epoch_data(&self) -> Result<(), Self::Error>;

    /// Deletes every HPKE key pair in the global (epoch-agnostic) key pair
    /// index whose public key is not in `retain`.
    ///
    /// Key pairs written with `write_encryption_key_pair` are indexed by
    /// public key alone, so that the target of an UpdateOther proposal finds
    /// its key pair whichever epoch partition wrote it.
    /// [`Self::delete_epoch_data`] therefore leaves them alone and they
    /// accumulate: without this sweep the private keys of leaves replaced
    /// long ago stay in storage, which weakens forward secrecy.
    ///
    /// Call it periodically with every public key that must stay usable:
    /// the leaf encryption keys in the tree of every epoch still held, and
    /// those of unconsumed KeyPackages if the implementation indexes them
    /// here.
    ///
    /// An entry of `retain` is a public key in the encoding the
    /// implementation indexes it by, which differs between implementations:
    /// see theirs.
    ///
    /// The default implementation deletes nothing.
    fn gc_encryption_keys_except(&self, retain: &[Vec<u8>]) -> Result<(), Self::Error> {
        let _ = retain;
        Ok(())
    }
}

pub trait OpenDmlsProvider:
    OpenMlsProvider<StorageProvider: DmlsStorageProvider<{ CURRENT_VERSION }>>
{
    fn provider_for_epoch(&self, epoch: DmlsEpoch) -> Self;
}
