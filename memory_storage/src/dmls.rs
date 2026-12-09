//! In-memory, epoch-partitioned storage backend for Decentralised MLS.
//!
//! [`DmlsMemoryStorage`] is a pure-Rust `StorageProvider` +
//! [`DmlsStorageProvider`] with the per-DMLS-epoch partitioning of the
//! `openmls_sqlite_storage` backend, for targets `libsqlite3-sys` cannot be
//! built for (`wasm32-unknown-unknown`). State is held in memory. To keep
//! it, an application either dumps the whole store
//! ([`DmlsMemoryStorage::export_bytes`]) or writes the rows that changed
//! since its last flush to a key-value store of its own
//! ([`DmlsMemoryStorage::compute_dirty`], [`DmlsMemoryStorage::hydrate`]).
//!
//! # Partitioning model
//!
//! The SQLite backend tags certain tables with a `dmls_epoch_id` column and
//! leaves the rest global. We mirror that split with two layers of
//! [`MemoryStorage`]:
//!
//! - a single **global** store for data that is NOT epoch-partitioned:
//!   signature key pairs, key packages, PSKs, and single HPKE encryption key
//!   pairs (`write_encryption_key_pair`). The latter are written with an
//!   epoch tag in SQLite but read epoch-agnostically (PRIMARY KEY is the
//!   public key) and are intentionally never epoch-deleted, so modelling
//!   them as global reproduces the SQLite net behaviour exactly, including
//!   the deliberate `delete_encryption_key_pairs` no-op that keeps
//!   self-updated leaf keys reachable for later fork-merge receivers.
//!
//! - a map of **per-epoch** stores for the partitioned data: group data
//!   (tree, context, group state, transcript hashes, secrets, join config,
//!   own leaf index, ...), epoch encryption key pairs, own leaf nodes, and
//!   queued proposals.
//!
//! Every [`DmlsMemoryStorage`] handle shares the same global store and the
//! same per-epoch map (via [`Arc`]); the handle differs only in which
//! [`DmlsEpoch`] its partitioned operations resolve to.
//! [`DmlsStorageProvider::storage_provider_for_epoch`] returns a handle bound
//! to a different epoch but backed by the same maps.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use openmls_traits::{
    dmls_traits::{DmlsEpoch, DmlsStorageProvider},
    storage::{traits, StorageProvider, CURRENT_VERSION},
};

use crate::{MemoryStorage, MemoryStorageError};

/// In-memory, epoch-partitioned DMLS storage. See the module documentation
/// for the partitioning model. Cheap to clone: clones share the same
/// underlying storage and differ only in the bound epoch.
#[derive(Clone)]
pub struct DmlsMemoryStorage {
    /// Data that is not partitioned by DMLS epoch.
    global: Arc<MemoryStorage>,
    /// Partitioned data, one [`MemoryStorage`] per [`DmlsEpoch`].
    epochs: Arc<RwLock<HashMap<DmlsEpoch, Arc<MemoryStorage>>>>,
    /// Last-persisted view of the whole store, used by [`Self::compute_dirty`]
    /// to compute the incremental delta against the live state. Shared across
    /// all handles (epoch-bound or not) so the delta is computed against one
    /// consistent baseline regardless of which handle triggers a flush.
    snapshot: Arc<RwLock<DmlsSnapshot>>,
    /// The epoch this handle's partitioned operations resolve to. The empty
    /// vector is the "root" epoch, matching `SqliteStorageProvider::new`.
    epoch: DmlsEpoch,
}

/// The public key an `EncryptionKeyPair` row of the global store is keyed by,
/// `None` for any other row. The row key is the label, the public key as
/// JSON (an `EncryptionKey` wrapping `VLBytes`: nested single-field objects
/// around the byte array, found by descending rather than assumed), then the
/// version.
fn encryption_key_pair_public_key(row_key: &[u8]) -> Option<Vec<u8>> {
    let json = row_key
        .strip_prefix(crate::ENCRYPTION_KEY_PAIR_LABEL)?
        .split_last_chunk::<2>()?
        .0;
    let mut value: serde_json::Value = serde_json::from_slice(json).ok()?;
    loop {
        match value {
            serde_json::Value::Array(bytes) => {
                return bytes
                    .iter()
                    .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                    .collect()
            }
            serde_json::Value::Object(mut fields) if fields.len() == 1 => {
                value = fields.values_mut().next().map(serde_json::Value::take)?;
            }
            _ => return None,
        }
    }
}

/// Reserved partition id for the global (non-epoch) store. Epoch partitions
/// use `[PARTITION_EPOCH_TAG] ++ epoch_bytes`, so the two can never collide.
const PARTITION_GLOBAL: &[u8] = &[0u8];
const PARTITION_EPOCH_TAG: u8 = 1;

fn epoch_partition_id(epoch_bytes: &[u8]) -> Vec<u8> {
    let mut id = Vec::with_capacity(1 + epoch_bytes.len());
    id.push(PARTITION_EPOCH_TAG);
    id.extend_from_slice(epoch_bytes);
    id
}

/// The store as of the last committed flush, partition by partition, for
/// the live state to be diffed against. Whole values are compared, so the
/// diff cannot miss a write the way per-mutation dirty tracking could (a
/// lost write means key or nonce reuse after a restore).
///
/// Each partition is recorded with the [`MemoryStorage`] write generation
/// it was captured at, and its rows behind an [`Arc`].
/// [`DmlsMemoryStorage::compute_dirty`] skips a partition whose live
/// generation equals the recorded one and shares its row map, so a flush
/// costs O(changed partitions), not O(store). The generation cannot
/// under-count: the only accessor that hands out the write guard bumps it.
#[derive(Default, Clone)]
pub struct DmlsSnapshot {
    /// `(write generation at capture, rows)` for the global partition.
    global: (u64, Arc<HashMap<Vec<u8>, Vec<u8>>>),
    /// Keyed by raw epoch bytes (`DmlsEpoch.0`).
    epochs: HashMap<Vec<u8>, (u64, Arc<HashMap<Vec<u8>, Vec<u8>>>)>,
}

/// One persisted row: a `(partition, key)` pair plus the new value, or `None`
/// to delete it.
pub type DirtyRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// The incremental changes to apply to durable storage to bring it in line
/// with the live store, produced by [`DmlsMemoryStorage::compute_dirty`].
pub struct DirtyBatch {
    /// Rows to upsert (`Some`) or delete (`None`), in `(partition, key, value)`
    /// form.
    pub rows: Vec<DirtyRow>,
    /// The complete set of `(partition, key)` pairs that exist after applying
    /// this batch. The caller persists this as the authoritative index/commit
    /// marker so a later [`DmlsMemoryStorage::hydrate`] knows exactly which
    /// rows to read back (for stores that cannot be enumerated by prefix).
    pub index: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether the `(partition, key)` set differs from the previous flush:
    /// a row was added or deleted (value updates do not count).
    /// When `false` the caller can skip rewriting the persisted index, which
    /// is itself O(total rows) to encode.
    pub index_changed: bool,
    /// The live state captured at diff time, which
    /// [`DmlsMemoryStorage::commit_snapshot`] adopts as the baseline once the
    /// durable write has succeeded. A failed flush leaves the baseline alone
    /// and the next attempt computes the same delta again.
    snapshot: DmlsSnapshot,
}

impl Default for DmlsMemoryStorage {
    fn default() -> Self {
        Self {
            global: Arc::new(MemoryStorage::default()),
            epochs: Arc::new(RwLock::new(HashMap::new())),
            snapshot: Arc::new(RwLock::new(DmlsSnapshot::default())),
            epoch: DmlsEpoch(Vec::new()),
        }
    }
}

impl DmlsMemoryStorage {
    /// Construct a fresh, empty in-memory DMLS store bound to the root epoch.
    pub fn new() -> Self {
        Self::default()
    }

    /// The partition store for the currently-bound epoch, created on first
    /// use.
    fn part(&self) -> Arc<MemoryStorage> {
        let mut map = self.epochs.write().unwrap();
        map.entry(self.epoch.clone())
            .or_insert_with(|| Arc::new(MemoryStorage::default()))
            .clone()
    }

    /// Serialise the entire store (global + all epoch partitions) to bytes,
    /// so it can be persisted (e.g. to IndexedDB on wasm) and restored across
    /// reloads via [`Self::import_bytes`]. The bound epoch is not part of the
    /// dump: a restored handle starts at the root epoch, as a new one does.
    pub fn export_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        fn dump_store(ms: &MemoryStorage) -> Vec<(Vec<u8>, Vec<u8>)> {
            ms.values()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }
        let global = dump_store(&self.global);
        let epochs: Vec<(Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)> = self
            .epochs
            .read()
            .unwrap()
            .iter()
            .map(|(epoch, ms)| (epoch.0.clone(), dump_store(ms)))
            .collect();
        serde_json::to_vec(&DmlsStorageDump { global, epochs })
    }

    /// Reconstruct a store from bytes produced by [`Self::export_bytes`].
    pub fn import_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let dump: DmlsStorageDump = serde_json::from_slice(bytes)?;
        let global = MemoryStorage::default();
        *global.values_mut() = dump.global.into_iter().collect();
        let mut epochs = HashMap::new();
        for (epoch, entries) in dump.epochs {
            let ms = MemoryStorage::default();
            *ms.values_mut() = entries.into_iter().collect();
            epochs.insert(DmlsEpoch(epoch), Arc::new(ms));
        }
        let store = Self {
            global: Arc::new(global),
            epochs: Arc::new(RwLock::new(epochs)),
            snapshot: Arc::new(RwLock::new(DmlsSnapshot::default())),
            epoch: DmlsEpoch(Vec::new()),
        };
        // Treat the imported state as already-persisted, so the first
        // `compute_dirty` after a blob import doesn't re-emit every row.
        *store.snapshot.write().unwrap() = store.live_snapshot();
        Ok(store)
    }

    /// Capture the current live state of every partition as a [`DmlsSnapshot`].
    ///
    /// Reads each partition's write generation *before* cloning its rows, so
    /// a concurrent write can only make the recorded generation stale (the
    /// next `compute_dirty` diffs that partition again), never ahead of the
    /// captured data.
    fn live_snapshot(&self) -> DmlsSnapshot {
        let global_gen = self.global.generation();
        let global = (global_gen, Arc::new(self.global.values().clone()));
        let epochs = self
            .epochs
            .read()
            .unwrap()
            .iter()
            .map(|(epoch, ms)| {
                let gen = ms.generation();
                (epoch.0.clone(), (gen, Arc::new(ms.values().clone())))
            })
            .collect();
        DmlsSnapshot { global, epochs }
    }

    /// Compute the incremental delta between the live store and the last
    /// committed snapshot. Does not advance the snapshot: the caller commits
    /// it via [`Self::commit_snapshot`] once the durable write has succeeded,
    /// so a crash or a failed write never leaves the snapshot ahead of what
    /// is on disk (which would risk reusing a consumed key after a restore).
    ///
    /// Call this while holding whatever lock serialises the application's
    /// MLS operations, so that the captured state is a consistent
    /// point-in-time view.
    pub fn compute_dirty(&self) -> DirtyBatch {
        let prev = self.snapshot.read().unwrap().clone();
        let mut rows: Vec<DirtyRow> = Vec::new();
        let mut index: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut index_changed = false;

        // Diff one partition's live rows against the previous snapshot,
        // recording dirty rows + the full index for it. Only called for
        // partitions whose write generation moved.
        fn diff_partition(
            pid: &[u8],
            cur: &HashMap<Vec<u8>, Vec<u8>>,
            old: Option<&HashMap<Vec<u8>, Vec<u8>>>,
            rows: &mut Vec<DirtyRow>,
            index: &mut Vec<(Vec<u8>, Vec<u8>)>,
            index_changed: &mut bool,
        ) {
            for (k, v) in cur.iter() {
                index.push((pid.to_vec(), k.clone()));
                match old.and_then(|o| o.get(k)) {
                    Some(prev_v) => {
                        if prev_v != v {
                            rows.push((pid.to_vec(), k.clone(), Some(v.clone())));
                        }
                    }
                    None => {
                        *index_changed = true;
                        rows.push((pid.to_vec(), k.clone(), Some(v.clone())));
                    }
                }
            }
            if let Some(old) = old {
                for k in old.keys() {
                    if !cur.contains_key(k) {
                        *index_changed = true;
                        rows.push((pid.to_vec(), k.clone(), None));
                    }
                }
            }
        }

        // Global partition: skip the clone + diff entirely when its write
        // generation hasn't moved since the snapshot; just re-emit its index
        // entries from (and share) the previous snapshot's map.
        let global_gen = self.global.generation();
        let global_snap = if global_gen == prev.global.0 {
            for k in prev.global.1.keys() {
                index.push((PARTITION_GLOBAL.to_vec(), k.clone()));
            }
            Arc::clone(&prev.global.1)
        } else {
            let cur = Arc::new(self.global.values().clone());
            diff_partition(
                PARTITION_GLOBAL,
                &cur,
                Some(&prev.global.1),
                &mut rows,
                &mut index,
                &mut index_changed,
            );
            cur
        };

        // Epoch partitions, same generation-gated treatment. Grab the Arc'd
        // store handles under the map lock, then work without it.
        let live_parts: Vec<(Vec<u8>, Arc<MemoryStorage>)> = self
            .epochs
            .read()
            .unwrap()
            .iter()
            .map(|(epoch, ms)| (epoch.0.clone(), Arc::clone(ms)))
            .collect();
        let mut epochs_snap: HashMap<Vec<u8>, (u64, Arc<HashMap<Vec<u8>, Vec<u8>>>)> =
            HashMap::with_capacity(live_parts.len());
        for (epoch_bytes, ms) in &live_parts {
            let pid = epoch_partition_id(epoch_bytes);
            let gen = ms.generation();
            let prev_part = prev.epochs.get(epoch_bytes);
            let snap = match prev_part {
                Some((prev_gen, prev_map)) if *prev_gen == gen => {
                    for k in prev_map.keys() {
                        index.push((pid.clone(), k.clone()));
                    }
                    Arc::clone(prev_map)
                }
                _ => {
                    let cur = Arc::new(ms.values().clone());
                    diff_partition(
                        &pid,
                        &cur,
                        prev_part.map(|(_, m)| m.as_ref()),
                        &mut rows,
                        &mut index,
                        &mut index_changed,
                    );
                    cur
                }
            };
            epochs_snap.insert(epoch_bytes.clone(), (gen, snap));
        }
        // Epoch partitions that existed at last persist but are now gone
        // (e.g. `delete_epoch_data` after a resolve): delete all their rows.
        for (epoch_bytes, (_, old)) in prev.epochs.iter() {
            if !epochs_snap.contains_key(epoch_bytes) {
                index_changed = true;
                let pid = epoch_partition_id(epoch_bytes);
                for k in old.keys() {
                    rows.push((pid.clone(), k.clone(), None));
                }
            }
        }

        DirtyBatch {
            rows,
            index,
            index_changed,
            snapshot: DmlsSnapshot {
                global: (global_gen, global_snap),
                epochs: epochs_snap,
            },
        }
    }

    /// Adopt the snapshot captured by a [`DirtyBatch`] as the new baseline,
    /// after its rows have been durably written. Call only on a successful
    /// flush.
    pub fn commit_snapshot(&self, batch: &DirtyBatch) {
        *self.snapshot.write().unwrap() = batch.snapshot.clone();
    }

    /// Rebuild the store from rows previously produced via [`Self::compute_dirty`]
    /// (and read back from durable storage on startup). `rows` is
    /// `(partition, key, value)`; the partition encoding matches
    /// [`Self::compute_dirty`]. The hydrated state is taken as the baseline
    /// snapshot, so the first post-hydrate `compute_dirty` is empty.
    pub fn hydrate(rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>) -> Self {
        let store = Self::default();
        {
            let mut global = store.global.values_mut();
            let mut epochs = store.epochs.write().unwrap();
            for (partition, key, value) in rows {
                if partition.as_slice() == PARTITION_GLOBAL {
                    global.insert(key, value);
                } else if partition.first() == Some(&PARTITION_EPOCH_TAG) {
                    let epoch_bytes = partition[1..].to_vec();
                    let ms = epochs
                        .entry(DmlsEpoch(epoch_bytes))
                        .or_insert_with(|| Arc::new(MemoryStorage::default()));
                    ms.values_mut().insert(key, value);
                }
            }
        }
        *store.snapshot.write().unwrap() = store.live_snapshot();
        store
    }

    /// The rows of one epoch's partition, from which another device that
    /// shares our leaf can take the group up (see [`Self::import_epoch`]).
    /// They hold the epoch's secrets: only ever transfer them encrypted.
    pub fn export_epoch(&self, epoch: &DmlsEpoch) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Some(ms) = self.epochs.read().unwrap().get(epoch).cloned() else {
            return Vec::new();
        };
        let rows = ms
            .values()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        rows
    }

    /// Take up an epoch from rows [`Self::export_epoch`] returned on another
    /// device, replacing any held for it.
    pub fn import_epoch(&self, epoch: &DmlsEpoch, rows: Vec<(Vec<u8>, Vec<u8>)>) {
        let ms = self
            .epochs
            .write()
            .unwrap()
            .entry(epoch.clone())
            .or_insert_with(|| Arc::new(MemoryStorage::default()))
            .clone();
        *ms.values_mut() = rows.into_iter().collect();
    }

    /// Whether the store holds any signature key pair. The counterpart of
    /// `SqliteStorageProvider::has_any_signature_key_pair`, with which it
    /// shares a signature (it cannot fail here).
    pub fn has_any_signature_key_pair(&self) -> Result<bool, MemoryStorageError> {
        let values = self.global.values();
        Ok(values
            .keys()
            .any(|k| k.starts_with(crate::SIGNATURE_KEY_PAIR_LABEL)))
    }

    /// The counterpart of
    /// `SqliteStorageProvider::key_package_owned_encryption_keys`. Always
    /// empty: here a KeyPackage's private keys live in its stored bundle, not
    /// in the key-pair index [`DmlsStorageProvider::gc_encryption_keys_except`]
    /// sweeps, so an unclaimed KeyPackage survives any sweep.
    pub fn key_package_owned_encryption_keys(&self) -> Result<Vec<Vec<u8>>, MemoryStorageError> {
        Ok(Vec::new())
    }

    /// How many HPKE key pairs the global index holds.
    pub fn encryption_key_pair_count(&self) -> usize {
        self.global
            .values()
            .keys()
            .filter(|k| encryption_key_pair_public_key(k).is_some())
            .count()
    }
}

/// Serde-friendly snapshot of a [`DmlsMemoryStorage`]. `MemoryStorage` keys
/// and values are arbitrary byte strings, so the maps are represented as
/// vectors of pairs (JSON object keys must be strings).
#[derive(serde::Serialize, serde::Deserialize)]
struct DmlsStorageDump {
    global: Vec<(Vec<u8>, Vec<u8>)>,
    epochs: Vec<(Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)>,
}

impl DmlsStorageProvider<CURRENT_VERSION> for DmlsMemoryStorage {
    fn epoch(&self) -> &DmlsEpoch {
        &self.epoch
    }

    fn storage_provider_for_epoch(&self, epoch: DmlsEpoch) -> Self {
        Self {
            global: self.global.clone(),
            epochs: self.epochs.clone(),
            snapshot: self.snapshot.clone(),
            epoch,
        }
    }

    fn clone_epoch_data(&self, destination_epoch: &DmlsEpoch) -> Result<(), Self::Error> {
        // Copying onto ourselves is a no-op (and would deadlock the per-store
        // lock below).
        if &self.epoch == destination_epoch {
            return Ok(());
        }

        // Snapshot the source partition (if any), then resolve the
        // destination partition, releasing the map lock between the two so we
        // never hold it across the per-store value locks.
        let src = self.epochs.read().unwrap().get(&self.epoch).cloned();
        let Some(src) = src else {
            // Nothing has been written for this epoch yet.
            return Ok(());
        };
        let dst = self
            .epochs
            .write()
            .unwrap()
            .entry(destination_epoch.clone())
            .or_insert_with(|| Arc::new(MemoryStorage::default()))
            .clone();

        // Mirror SQLite's `INSERT OR IGNORE`: copy every key/value from the
        // source epoch into the destination, leaving any value the
        // destination already holds untouched.
        let src_values = src.values();
        let mut dst_values = dst.values_mut();
        for (key, value) in src_values.iter() {
            dst_values
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        Ok(())
    }

    /// An entry of `retain` is the raw bytes of a public key.
    fn gc_encryption_keys_except(&self, retain: &[Vec<u8>]) -> Result<(), Self::Error> {
        let mut values = self.global.values_mut();
        values.retain(|key, _| {
            let Some(public_key) = encryption_key_pair_public_key(key) else {
                return true;
            };
            retain.iter().any(|keep| *keep == public_key)
        });
        Ok(())
    }

    fn delete_epoch_data(&self) -> Result<(), Self::Error> {
        // Drop this epoch's whole partition. Encryption key pairs live in the
        // global store and are deliberately NOT removed here, matching the
        // SQLite `delete_encryption_key_pairs` no-op.
        self.epochs.write().unwrap().remove(&self.epoch);
        Ok(())
    }
}

impl StorageProvider<CURRENT_VERSION> for DmlsMemoryStorage {
    type Error = MemoryStorageError;

    // ---- partitioned: group state ----------------------------------------

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.part().write_mls_join_config(group_id, config)
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.part().append_own_leaf_node(group_id, leaf_node)
    }

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        self.part().queue_proposal(group_id, proposal_ref, proposal)
    }

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.part().write_tree(group_id, tree)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.part()
            .write_interim_transcript_hash(group_id, interim_transcript_hash)
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.part().write_context(group_id, group_context)
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.part()
            .write_confirmation_tag(group_id, confirmation_tag)
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.part().write_group_state(group_id, group_state)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.part().write_message_secrets(group_id, message_secrets)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.part()
            .write_resumption_psk_store(group_id, resumption_psk_store)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.part().write_own_leaf_index(group_id, own_leaf_index)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.part()
            .write_group_epoch_secrets(group_id, group_epoch_secrets)
    }

    // ---- partitioned: epoch encryption key pairs --------------------------

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.part()
            .write_encryption_epoch_key_pairs(group_id, epoch, leaf_index, key_pairs)
    }

    // ---- global: crypto objects -------------------------------------------

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.global
            .write_signature_key_pair(public_key, signature_key_pair)
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.global.write_encryption_key_pair(public_key, key_pair)
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.global.write_key_package(hash_ref, key_package)
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.global.write_psk(psk_id, psk)
    }

    // ---- partitioned: group state getters ---------------------------------

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.part().mls_group_join_config(group_id)
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.part().own_leaf_nodes(group_id)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.part().queued_proposal_refs(group_id)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        self.part().queued_proposals(group_id)
    }

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.part().tree(group_id)
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.part().group_context(group_id)
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.part().interim_transcript_hash(group_id)
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.part().confirmation_tag(group_id)
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.part().group_state(group_id)
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.part().message_secrets(group_id)
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.part().resumption_psk_store(group_id)
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.part().own_leaf_index(group_id)
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.part().group_epoch_secrets(group_id)
    }

    // ---- partitioned: epoch encryption key pair getter --------------------

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        self.part()
            .encryption_epoch_key_pairs(group_id, epoch, leaf_index)
    }

    // ---- global: crypto object getters ------------------------------------

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.global.signature_key_pair(public_key)
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.global.encryption_key_pair(public_key)
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.global.key_package(hash_ref)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.global.psk(psk_id)
    }

    // ---- partitioned: group state deleters --------------------------------

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        self.part().remove_proposal(group_id, proposal_ref)
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_own_leaf_nodes(group_id)
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_group_config(group_id)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_tree(group_id)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_confirmation_tag(group_id)
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_group_state(group_id)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_context(group_id)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_interim_transcript_hash(group_id)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_message_secrets(group_id)
    }

    fn write_message_secrets_head<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecretsHeadRef: traits::MessageSecretsHeadRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        head: &MessageSecretsHeadRef,
    ) -> Result<(), Self::Error> {
        self.part().write_message_secrets_head(group_id, head)
    }

    fn message_secrets_head<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecretsHead: traits::MessageSecretsHead<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecretsHead>, Self::Error> {
        self.part().message_secrets_head(group_id)
    }

    fn delete_message_secrets_head<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_message_secrets_head(group_id)
    }

    fn write_past_epoch_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        PastEpochTree: traits::PastEpochTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        tree: &PastEpochTree,
    ) -> Result<(), Self::Error> {
        self.part().write_past_epoch_tree(group_id, epoch, tree)
    }

    fn past_epoch_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        PastEpochTree: traits::PastEpochTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
    ) -> Result<Option<PastEpochTree>, Self::Error> {
        self.part().past_epoch_tree(group_id, epoch)
    }

    fn delete_past_epoch_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
    ) -> Result<(), Self::Error> {
        self.part().delete_past_epoch_tree(group_id, epoch)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_all_resumption_psk_secrets(group_id)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_own_leaf_index(group_id)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part().delete_group_epoch_secrets(group_id)
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.part()
            .clear_proposal_queue::<GroupId, ProposalRef>(group_id)
    }

    // ---- partitioned: epoch encryption key pair deleter -------------------

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        self.part()
            .delete_encryption_epoch_key_pairs(group_id, epoch, leaf_index)
    }

    // ---- global: crypto object deleters -----------------------------------

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.global.delete_signature_key_pair(public_key)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.global.delete_encryption_key_pair(public_key)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.global.delete_key_package(hash_ref)
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.global.delete_psk(psk_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The persist diff is incremental: a flush touches only the partitions
    /// whose write generation moved, a value update does not force an index
    /// rewrite, and an uncommitted (failed) flush computes the same delta
    /// again.
    #[test]
    fn compute_dirty_is_incremental_and_generation_gated() {
        let store = DmlsMemoryStorage::new();
        let e1 = DmlsEpoch(vec![1]);
        let e2 = DmlsEpoch(vec![2]);

        // Seed: one global row, one row in each of two epoch partitions.
        store
            .global
            .values_mut()
            .insert(b"g1".to_vec(), b"v1".to_vec());
        let h1 = store.storage_provider_for_epoch(e1.clone());
        h1.part().values_mut().insert(b"a".to_vec(), b"1".to_vec());
        let h2 = store.storage_provider_for_epoch(e2.clone());
        h2.part().values_mut().insert(b"b".to_vec(), b"2".to_vec());

        // First flush: everything dirty; the key set changed.
        let batch = store.compute_dirty();
        assert_eq!(batch.rows.len(), 3);
        assert!(batch.index_changed);
        assert_eq!(batch.index.len(), 3);
        store.commit_snapshot(&batch);

        // No writes since: nothing dirty, no index rewrite needed, but the
        // index is still complete (it doubles as the hydrate listing).
        let batch = store.compute_dirty();
        assert!(batch.rows.is_empty());
        assert!(!batch.index_changed);
        assert_eq!(batch.index.len(), 3);
        store.commit_snapshot(&batch);

        // Pure value update in ONE partition: exactly that row is emitted
        // and the index need not be rewritten.
        h1.part().values_mut().insert(b"a".to_vec(), b"1x".to_vec());
        let batch = store.compute_dirty();
        assert_eq!(
            batch.rows,
            vec![(
                epoch_partition_id(&e1.0),
                b"a".to_vec(),
                Some(b"1x".to_vec())
            )]
        );
        assert!(!batch.index_changed);
        assert_eq!(batch.index.len(), 3);
        // Simulate a failed durable write: do NOT commit. The same delta
        // must be recomputed on the next attempt (no lost writes).
        let again = store.compute_dirty();
        assert_eq!(again.rows, batch.rows);
        store.commit_snapshot(&again);

        // New key in the global partition: index grows.
        store
            .global
            .values_mut()
            .insert(b"g2".to_vec(), b"v2".to_vec());
        let batch = store.compute_dirty();
        assert_eq!(batch.rows.len(), 1);
        assert!(batch.index_changed);
        assert_eq!(batch.index.len(), 4);
        store.commit_snapshot(&batch);

        // Deleting a whole epoch partition emits per-row deletes and shrinks
        // the index.
        h2.delete_epoch_data().unwrap();
        let batch = store.compute_dirty();
        assert_eq!(
            batch.rows,
            vec![(epoch_partition_id(&e2.0), b"b".to_vec(), None)]
        );
        assert!(batch.index_changed);
        assert_eq!(batch.index.len(), 3);
        store.commit_snapshot(&batch);

        // Quiescent again afterwards.
        let batch = store.compute_dirty();
        assert!(batch.rows.is_empty());
        assert!(!batch.index_changed);
    }

    /// A store with a row in the global partition and in two epochs'.
    fn seeded() -> (DmlsMemoryStorage, DmlsEpoch, DmlsEpoch) {
        let store = DmlsMemoryStorage::new();
        let (e1, e2) = (DmlsEpoch(vec![1]), DmlsEpoch(vec![2]));
        store
            .global
            .values_mut()
            .insert(b"g".to_vec(), b"v".to_vec());
        for (epoch, row) in [(&e1, b"a"), (&e2, b"b")] {
            let handle = store.storage_provider_for_epoch(epoch.clone());
            handle
                .part()
                .values_mut()
                .insert(row.to_vec(), row.to_vec());
        }
        (store, e1, e2)
    }

    /// Every row of a store: its epoch (`None` for the global partition),
    /// key and value.
    fn rows(store: &DmlsMemoryStorage) -> Vec<(Option<Vec<u8>>, Vec<u8>, Vec<u8>)> {
        let snapshot = store.live_snapshot();
        let global = snapshot.global.1.iter().map(|(k, v)| (None, k, v));
        let epochs = snapshot.epochs.iter().flat_map(|(epoch, (_, map))| {
            map.iter().map(move |(k, v)| (Some(epoch.clone()), k, v))
        });
        let mut rows: Vec<_> = global
            .chain(epochs)
            .map(|(epoch, k, v)| (epoch, k.clone(), v.clone()))
            .collect();
        rows.sort();
        rows
    }

    #[test]
    fn hydrate_rebuilds_the_store_from_flushed_rows() {
        let (store, ..) = seeded();
        let flushed = store
            .compute_dirty()
            .rows
            .into_iter()
            .map(|(partition, key, value)| (partition, key, value.unwrap()))
            .collect();
        let hydrated = DmlsMemoryStorage::hydrate(flushed);
        assert_eq!(rows(&hydrated), rows(&store));
        // What it was hydrated from is its baseline: nothing to flush.
        let batch = hydrated.compute_dirty();
        assert!(batch.rows.is_empty());
        assert_eq!(batch.index.len(), 3);
    }

    #[test]
    fn export_bytes_round_trips() {
        let (store, ..) = seeded();
        let imported = DmlsMemoryStorage::import_bytes(&store.export_bytes().unwrap()).unwrap();
        assert!(imported.compute_dirty().rows.is_empty());
        assert_eq!(rows(&imported), rows(&store));
    }

    #[test]
    fn import_epoch_replaces_that_epoch_only() {
        let (store, e1, e2) = seeded();
        let other = DmlsMemoryStorage::new();
        let stale = other.storage_provider_for_epoch(e1.clone());
        stale.part().values_mut().insert(b"old".to_vec(), vec![]);

        other.import_epoch(&e1, store.export_epoch(&e1));
        assert_eq!(
            other.export_epoch(&e1),
            vec![(b"a".to_vec(), b"a".to_vec())]
        );
        assert!(other.export_epoch(&e2).is_empty());
        assert!(other.global.values().is_empty());
    }

    #[test]
    fn clone_epoch_data_keeps_what_the_destination_holds() {
        let (store, e1, e2) = seeded();
        let source = store.storage_provider_for_epoch(e1);
        source
            .part()
            .values_mut()
            .insert(b"b".to_vec(), b"a".to_vec());
        source.clone_epoch_data(&e2).unwrap();
        let cloned: Vec<_> = rows(&store)
            .into_iter()
            .filter(|(epoch, ..)| epoch.as_deref() == Some(&[2]))
            .map(|(_, key, value)| (key, value))
            .collect();
        assert_eq!(
            cloned,
            vec![
                (b"a".to_vec(), b"a".to_vec()),
                (b"b".to_vec(), b"b".to_vec())
            ]
        );
    }

    #[test]
    fn has_any_signature_key_pair_sees_only_signature_keys() {
        let (store, ..) = seeded();
        assert!(!store.has_any_signature_key_pair().unwrap());
        store
            .global
            .values_mut()
            .insert(crate::SIGNATURE_KEY_PAIR_LABEL.to_vec(), vec![]);
        assert!(store.has_any_signature_key_pair().unwrap());
        assert!(store
            .key_package_owned_encryption_keys()
            .unwrap()
            .is_empty());
    }
}
