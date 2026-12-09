use std::collections::{BTreeSet, VecDeque};

use crate::schedule::message_secrets::MessageSecrets;

use super::*;

// Internal helper struct; `pub(crate)` so that `crate::storage` can make it
// a storage entity.
#[derive(Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone, PartialEq))]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
pub(crate) struct EpochTree {
    epoch: u64,
    message_secrets: MessageSecrets,
    leaves: Vec<Member>,
}

/// Can store message secrets for up to `max_epochs`. The trees are added with [`self::add()`] and can be queried
/// with [`Self::get_epoch()`].
#[derive(Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone))]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
pub(crate) struct MessageSecretsStore {
    // Maximum size of the `past_epoch_trees` list.
    pub(crate) max_epochs: usize,
    // Past message secrets.
    past_epoch_trees: VecDeque<EpochTree>,
    // The message secrets of the current epoch.
    message_secrets: MessageSecrets,
    // Past epochs whose trees changed (were added, or had a ratchet
    // advanced) since the last [`Self::persist`]. Bookkeeping for
    // [`Self::persist`], never serialized.
    #[serde(skip)]
    dirty_epochs: BTreeSet<u64>,
    // Past epochs evicted from the ring since the last [`Self::persist`];
    // their stored trees are deleted on the next persist.
    #[serde(skip)]
    evicted_epochs: BTreeSet<u64>,
}

/// What a [`MessageSecretsStore`] is stored as, next to one [`EpochTree`]
/// per past epoch: the current epoch's secrets and the past epochs held,
/// oldest first. The head is written after every message (the current
/// ratchet advanced), a past epoch's tree only when it changes, so that a
/// message does not cost a write of every retained epoch.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
pub(crate) struct MessageSecretsHead {
    pub(crate) max_epochs: usize,
    pub(crate) past_epochs: Vec<u64>,
    pub(crate) message_secrets: MessageSecrets,
}

/// Write-side view of [`MessageSecretsHead`]: borrows the current
/// secrets ([`MessageSecrets`] is deliberately not `Clone` outside
/// tests). Field names and order MUST match [`MessageSecretsHead`]:
/// one is serialised, the other deserialised from it.
#[derive(Serialize)]
pub(crate) struct MessageSecretsHeadRef<'a> {
    pub(crate) max_epochs: usize,
    pub(crate) past_epochs: Vec<u64>,
    pub(crate) message_secrets: &'a MessageSecrets,
}

// Equality over the persisted fields only, not the dirty/evicted
// bookkeeping: a store compares equal to itself persisted and loaded.
#[cfg(any(test, feature = "test-utils"))]
impl PartialEq for MessageSecretsStore {
    fn eq(&self, other: &Self) -> bool {
        self.max_epochs == other.max_epochs
            && self.past_epoch_trees == other.past_epoch_trees
            && self.message_secrets == other.message_secrets
    }
}

#[cfg(not(feature = "crypto-debug"))]
impl core::fmt::Debug for MessageSecretsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageSecretsStore")
            .field("max_epochs", &"***")
            .field("past_epoch_trees", &"***")
            .field("message_secrets", &"***")
            .finish()
    }
}

impl MessageSecretsStore {
    /// Create a new store that can hold up to `max_past_epochs` message secrets.
    /// If `max_past_epochs` is 0, only the current epoch is being stored.
    pub(crate) fn new_with_secret(max_epochs: usize, message_secrets: MessageSecrets) -> Self {
        Self {
            max_epochs,
            past_epoch_trees: VecDeque::new(),
            message_secrets,
            dirty_epochs: BTreeSet::new(),
            evicted_epochs: BTreeSet::new(),
        }
    }

    /// Resize the store.
    pub(crate) fn resize(&mut self, max_past_epochs: usize) {
        self.max_epochs = max_past_epochs;
        // Evict the oldest entries (the front) beyond the new cap.
        let num_epochs_out = self.past_epoch_trees.len().saturating_sub(max_past_epochs);
        for evicted in self.past_epoch_trees.drain(..num_epochs_out) {
            self.evicted_epochs.insert(evicted.epoch);
            self.dirty_epochs.remove(&evicted.epoch);
        }
    }

    /// Add a secret tree for a given epoch `group_epoch`.
    /// Note that this does not take the epoch into account and pops out the
    /// oldest element.
    pub(crate) fn add(
        &mut self,
        group_epoch: impl Into<GroupEpoch>,
        message_secrets: MessageSecrets,
        leaves: Vec<Member>,
    ) {
        // Don't store the tree if it's not intended
        if self.max_epochs == 0 {
            return;
        }
        if self.past_epoch_trees.len() >= self.max_epochs {
            for evicted in self
                .past_epoch_trees
                .iter()
                .take(self.past_epoch_trees.len() - (self.max_epochs - 1))
            {
                self.evicted_epochs.insert(evicted.epoch);
                self.dirty_epochs.remove(&evicted.epoch);
            }
            self.past_epoch_trees.rotate_left(1);
            self.past_epoch_trees.truncate(self.max_epochs - 1);
        }
        let epoch = group_epoch.into().as_u64();
        self.dirty_epochs.insert(epoch);
        self.evicted_epochs.remove(&epoch);
        self.past_epoch_trees.push_back(EpochTree {
            epoch,
            message_secrets,
            leaves,
        });
        debug_assert!(
            self.max_epochs >= self.past_epoch_trees.len(),
            "Only {} past secrets must be stored but we found {}",
            self.max_epochs,
            self.past_epoch_trees.len()
        );
    }

    /// Get a mutable reference to a secret tree for a given epoch `group_epoch`.
    /// If no message secrets are found for that epoch, `None` is returned.
    pub(crate) fn secrets_for_epoch_mut(
        &mut self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<&mut MessageSecrets> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter_mut() {
            if epoch_tree.epoch == epoch {
                // The caller may advance a ratchet inside the tree.
                self.dirty_epochs.insert(epoch);
                return Some(&mut epoch_tree.message_secrets);
            }
        }
        None
    }

    /// Get a reference to a secret tree for a given epoch `group_epoch`.
    /// If no message secrets are found for that epoch, `None` is returned.
    pub(crate) fn secrets_for_epoch(
        &self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<&MessageSecrets> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter() {
            if epoch_tree.epoch == epoch {
                return Some(&epoch_tree.message_secrets);
            }
        }
        None
    }

    /// Get a mutable reference to a secret tree for a given epoch `group_epoch`.
    /// Return a mutable reference to the [`MessageSecrets`] and a slice to the
    /// [`Member`]s of the epoch.
    pub(crate) fn secrets_and_leaves_for_epoch_mut(
        &mut self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<(&mut MessageSecrets, &[Member])> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter_mut() {
            if epoch_tree.epoch == epoch {
                // The caller may advance a ratchet inside the tree.
                self.dirty_epochs.insert(epoch);
                return Some((&mut epoch_tree.message_secrets, &epoch_tree.leaves));
            }
        }
        None
    }

    /// Return a slice with the [`Member`]s of the `group_epoch`.
    pub(crate) fn leaves_for_epoch(&self, group_epoch: impl Into<GroupEpoch>) -> &[Member] {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter() {
            if epoch_tree.epoch == epoch {
                return &epoch_tree.leaves;
            }
        }
        &[]
    }

    /// Check if the provided epoch contains a leaf index.
    pub(crate) fn epoch_has_leaf(
        &self,
        group_epoch: GroupEpoch,
        leaf_index: LeafNodeIndex,
    ) -> bool {
        self.past_epoch_trees.iter().any(|t| {
            t.epoch == group_epoch.0
                && t.leaves
                    .iter()
                    .any(|Member { index, .. }| *index == leaf_index)
        })
    }

    /// Get a mutable reference to the message secrets of the current epoch.
    pub(crate) fn message_secrets_mut(&mut self) -> &mut MessageSecrets {
        &mut self.message_secrets
    }

    /// Get a reference to the message secrets of the current epoch.
    pub(crate) fn message_secrets(&self) -> &MessageSecrets {
        &self.message_secrets
    }

    /// Persist this store: the head, and the trees of the past epochs that
    /// changed since the last persist, deleting those of evicted ones. The
    /// trees are written before the head that names them, so that a crash
    /// in between does not leave a head naming a tree that is not there.
    pub(crate) fn persist<
        Storage: crate::storage::StorageProvider,
        GId: openmls_traits::storage::traits::GroupId<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        &mut self,
        storage: &Storage,
        group_id: &GId,
    ) -> Result<(), Storage::Error> {
        for tree in self.past_epoch_trees.iter() {
            if self.dirty_epochs.contains(&tree.epoch) {
                storage.write_past_epoch_tree(group_id, &GroupEpoch(tree.epoch), tree)?;
            }
        }
        storage.write_message_secrets_head(
            group_id,
            &MessageSecretsHeadRef {
                max_epochs: self.max_epochs,
                past_epochs: self.past_epoch_trees.iter().map(|t| t.epoch).collect(),
                message_secrets: &self.message_secrets,
            },
        )?;
        for epoch in &self.evicted_epochs {
            storage.delete_past_epoch_tree(group_id, &GroupEpoch(*epoch))?;
        }
        self.evicted_epochs.clear();
        self.dirty_epochs.clear();
        Ok(())
    }

    /// Persist the head and every tree, dirty or not.
    pub(crate) fn persist_all<
        Storage: crate::storage::StorageProvider,
        GId: openmls_traits::storage::traits::GroupId<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        &mut self,
        storage: &Storage,
        group_id: &GId,
    ) -> Result<(), Storage::Error> {
        self.dirty_epochs = self.past_epoch_trees.iter().map(|t| t.epoch).collect();
        self.persist(storage, group_id)
    }

    /// [`Self::persist_all`] for a caller that only has `&self`
    /// (`MlsGroup::store`). Leaves the bookkeeping alone, so a later
    /// [`Self::persist`] may write a tree again but never skips one.
    pub(crate) fn persist_all_ref<
        Storage: crate::storage::StorageProvider,
        GId: openmls_traits::storage::traits::GroupId<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        &self,
        storage: &Storage,
        group_id: &GId,
    ) -> Result<(), Storage::Error> {
        for tree in self.past_epoch_trees.iter() {
            storage.write_past_epoch_tree(group_id, &GroupEpoch(tree.epoch), tree)?;
        }
        storage.write_message_secrets_head(
            group_id,
            &MessageSecretsHeadRef {
                max_epochs: self.max_epochs,
                past_epochs: self.past_epoch_trees.iter().map(|t| t.epoch).collect(),
                message_secrets: &self.message_secrets,
            },
        )
    }

    /// Load a store, `None` if there is none. One that was stored as a
    /// single value (`StorageProvider::write_message_secrets`) is written
    /// back as a head and trees, and the single value deleted.
    ///
    /// A past epoch the head names whose tree is missing is skipped:
    /// messages of that epoch then fail as if it had been evicted.
    pub(crate) fn load<
        Storage: crate::storage::StorageProvider,
        GId: openmls_traits::storage::traits::GroupId<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        storage: &Storage,
        group_id: &GId,
    ) -> Result<Option<Self>, Storage::Error> {
        if let Some(head) = storage.message_secrets_head::<_, MessageSecretsHead>(group_id)? {
            let mut past_epoch_trees = VecDeque::with_capacity(head.past_epochs.len());
            for epoch in &head.past_epochs {
                match storage.past_epoch_tree::<_, _, EpochTree>(group_id, &GroupEpoch(*epoch))? {
                    Some(tree) => past_epoch_trees.push_back(tree),
                    None => {
                        log::debug!("message-secrets head names epoch {epoch} but its tree is missing; skipping");
                    }
                }
            }
            return Ok(Some(Self {
                max_epochs: head.max_epochs,
                past_epoch_trees,
                message_secrets: head.message_secrets,
                dirty_epochs: BTreeSet::new(),
                evicted_epochs: BTreeSet::new(),
            }));
        }
        // Stored as a single value: move it to a head and trees.
        if let Some(mut store) = storage.message_secrets::<_, MessageSecretsStore>(group_id)? {
            store.persist_all(storage, group_id)?;
            storage.delete_message_secrets(group_id)?;
            return Ok(Some(store));
        }
        Ok(None)
    }

    /// Delete the head, every tree it names, and any store kept as a
    /// single value.
    pub(crate) fn delete_from<
        Storage: crate::storage::StorageProvider,
        GId: openmls_traits::storage::traits::GroupId<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        storage: &Storage,
        group_id: &GId,
    ) -> Result<(), Storage::Error> {
        if let Some(head) = storage.message_secrets_head::<_, MessageSecretsHead>(group_id)? {
            for epoch in &head.past_epochs {
                storage.delete_past_epoch_tree(group_id, &GroupEpoch(*epoch))?;
            }
        }
        storage.delete_message_secrets_head(group_id)?;
        storage.delete_message_secrets(group_id)
    }
}

#[cfg(test)]
mod tests {
    use openmls_memory_storage::MemoryStorage;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::{storage::StorageProvider as _, types::Ciphersuite, OpenMlsProvider as _};

    use super::*;
    use crate::binary_tree::LeafNodeIndex;

    const CS: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

    fn store_with_past_epochs(provider: &OpenMlsRustCrypto, n: u64) -> MessageSecretsStore {
        let rng = provider.rand();
        let mut store = MessageSecretsStore::new_with_secret(
            8,
            MessageSecrets::random(CS, rng, LeafNodeIndex::new(0)),
        );
        for epoch in 0..n {
            store.add(
                GroupEpoch::from(epoch),
                MessageSecrets::random(CS, rng, LeafNodeIndex::new(0)),
                Vec::new(),
            );
        }
        store
    }

    /// A persisted store loads back equal, and a persist writes only the
    /// head and the trees that changed.
    #[test]
    fn split_persistence_round_trips() {
        let provider = OpenMlsRustCrypto::default();
        let storage = MemoryStorage::default();
        let group_id = GroupId::from_slice(b"room");

        let mut store = store_with_past_epochs(&provider, 3);
        store.persist_all(&storage, &group_id).unwrap();

        let loaded = MessageSecretsStore::load(&storage, &group_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, store);

        // After a clean persist nothing is dirty: a second persist writes
        // the head only (observable as: deleting all tree rows out from
        // under it leaves them deleted).
        store.persist(&storage, &group_id).unwrap();
        for epoch in [0u64, 1, 2] {
            storage
                .delete_past_epoch_tree(&group_id, &GroupEpoch(epoch))
                .unwrap();
        }
        store.persist(&storage, &group_id).unwrap();
        for epoch in [0u64, 1, 2] {
            let tree: Option<EpochTree> = storage
                .past_epoch_tree(&group_id, &GroupEpoch(epoch))
                .unwrap();
            assert!(tree.is_none(), "a clean persist must not rewrite tree rows");
        }

        // Touching a past epoch's secrets re-marks it dirty and the next
        // persist rewrites exactly that tree.
        store.secrets_for_epoch_mut(GroupEpoch::from(1u64)).unwrap();
        store.persist(&storage, &group_id).unwrap();
        let tree: Option<EpochTree> = storage.past_epoch_tree(&group_id, &GroupEpoch(1)).unwrap();
        assert!(tree.is_some(), "the touched epoch's tree is rewritten");
        let tree: Option<EpochTree> = storage.past_epoch_tree(&group_id, &GroupEpoch(2)).unwrap();
        assert!(tree.is_none(), "untouched epochs are not");
    }

    /// A store written as a single value loads, is moved to a head and
    /// trees, and the single value is deleted.
    #[test]
    fn single_value_store_migrates_on_load() {
        let provider = OpenMlsRustCrypto::default();
        let storage = MemoryStorage::default();
        let group_id = GroupId::from_slice(b"room");

        let store = store_with_past_epochs(&provider, 2);
        storage.write_message_secrets(&group_id, &store).unwrap();

        let loaded = MessageSecretsStore::load(&storage, &group_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, store);

        // The single value is gone, and a second load reads the head and
        // trees.
        let single: Option<MessageSecretsStore> = storage.message_secrets(&group_id).unwrap();
        assert!(single.is_none(), "single value deleted after migration");
        let again = MessageSecretsStore::load(&storage, &group_id)
            .unwrap()
            .unwrap();
        assert_eq!(again, store);

        // Eviction deletes the tree row.
        let mut store = loaded;
        store.resize(1);
        store.persist(&storage, &group_id).unwrap();
        let tree: Option<EpochTree> = storage.past_epoch_tree(&group_id, &GroupEpoch(0)).unwrap();
        assert!(tree.is_none(), "evicted epoch's tree row deleted");
    }
}
