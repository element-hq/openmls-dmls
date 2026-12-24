use tls_codec::{TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize};

use crate::group::GroupId;

use super::{Deserialize, Serialize};

/// # Generation Extension
///
/// The generation extension indicates the relative age of a key package for a
/// given (group, owner) pair. KeyPackages for the same owner in the same group
/// are newer if the generation is larger. This is the cryptographic signal used
/// during fork-merge in Decentralised MLS to select the most recent KeyPackage
/// for a user when multiple forks contain differing leaves for that user, and
/// to enforce monotonic freshness against KeyPackage replay/downgrade.
///
/// All "init" KeyPackages (i.e. those uploaded to a key-distribution mechanism
/// and not yet bound to a specific group) carry generation 0. Each time the
/// owner publishes a new KeyPackage for use in a particular group, the
/// generation is incremented.
#[derive(
    PartialEq,
    Eq,
    Clone,
    Debug,
    Serialize,
    Deserialize,
    TlsSize,
    TlsSerialize,
    TlsDeserialize,
    TlsDeserializeBytes,
)]
pub struct GenerationExtension {
    generation: u64,
    group_id: GroupId,
}

impl GenerationExtension {
    /// Create a new generation extension with the given generation number for a
    /// specific group.
    pub fn new(generation: u64, group_id: &GroupId) -> Self {
        Self {
            generation,
            group_id: group_id.clone(),
        }
    }

    /// Get the generation number.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Get the group ID this generation marker is bound to.
    pub fn group_id(&self) -> &GroupId {
        &self.group_id
    }
}
