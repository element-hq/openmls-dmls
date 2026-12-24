//! This module contains the [`DmlsGroup`] struct, which is a wrapper around
//! [`MlsGroup`] that provides DMLS-specific functionality.
use std::{mem, ops::Deref};

use openmls_traits::{
    crypto::OpenMlsCrypto,
    dmls_traits::{DmlsEpoch, DmlsStorageProvider as _, OpenDmlsProvider},
    random::OpenMlsRand,
    signatures::Signer,
    storage::StorageProvider,
};
use thiserror::Error;

use crate::{
    error::LibraryError,
    group::{
        mls_group::builder::MlsGroupBuilder, ExportSecretError, ExternalCommitError, GroupId,
        MergeCommitError, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsGroupState,
        MlsGroupStateError, NewGroupError, StagedCommit, StagedWelcome, WelcomeError,
    },
    messages::group_info::VerifiableGroupInfo,
    prelude::{CredentialWithKey, MlsMessageOut},
    schedule::GroupEpochSecrets,
    storage::{DmlsStorageProvider, OpenMlsProvider},
};

/// The [`DmlsGroup`] struct is a wrapper around [`MlsGroup`] that provides
/// DMLS-specific functionality.
pub struct DmlsGroup(pub(super) MlsGroup);

impl Deref for DmlsGroup {
    type Target = MlsGroup;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Error type for merging pending commits in DMLS groups.
#[derive(Debug, Error)]
pub enum DmlsMergePendingError<StorageError> {
    /// Error merging the commit.
    #[error(transparent)]
    DmlsMergeError(#[from] DmlsMergeError<StorageError>),
    /// Group state error.
    #[error(transparent)]
    GroupStateError(#[from] MlsGroupStateError),
}

/// Error type for merging commits in DMLS groups.
#[derive(Debug, Error)]
pub enum DmlsMergeError<StorageError> {
    /// Error merging the commit.
    #[error(transparent)]
    MergeCommitError(#[from] MergeCommitError<StorageError>),
    /// Error exporting the epoch ID.
    #[error(transparent)]
    ExportSecretError(#[from] ExportSecretError),
}

impl DmlsGroup {
    /// Creates a new [`DmlsGroup`] with a random [`GroupId`].
    pub fn new<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        mls_group_create_config: &MlsGroupCreateConfig,
        credential_with_key: CredentialWithKey,
    ) -> Result<Self, NewGroupError<<Provider as OpenMlsProvider>::StorageError>> {
        Self::new_inner(
            provider,
            signer,
            mls_group_create_config,
            credential_with_key,
            None,
        )
    }

    /// Creates a new [`DmlsGroup`] with the given [`GroupId`]. For an
    /// application that derives the group id from an identifier of its own
    /// (a chat room's, say), so that whoever joins from a Welcome can check
    /// that the group is the one the invitation claims it is.
    pub fn new_with_group_id<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        mls_group_create_config: &MlsGroupCreateConfig,
        credential_with_key: CredentialWithKey,
        group_id: GroupId,
    ) -> Result<Self, NewGroupError<<Provider as OpenMlsProvider>::StorageError>> {
        Self::new_inner(
            provider,
            signer,
            mls_group_create_config,
            credential_with_key,
            Some(group_id),
        )
    }

    fn new_inner<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        mls_group_create_config: &MlsGroupCreateConfig,
        credential_with_key: CredentialWithKey,
        group_id: Option<GroupId>,
    ) -> Result<Self, NewGroupError<<Provider as OpenMlsProvider>::StorageError>> {
        let ciphersuite = mls_group_create_config.ciphersuite();
        let rand_temp_epoch = provider
            .rand()
            .random_vec(ciphersuite.hash_length())
            .unwrap();
        let temp_epoch = DmlsEpoch(rand_temp_epoch);
        let temp_epoch_provider = provider.provider_for_epoch(temp_epoch.clone());
        let mut builder = MlsGroupBuilder::new();
        if let Some(gid) = group_id {
            builder = builder.with_group_id(gid);
        }
        let group = builder.build_internal(
            &temp_epoch_provider,
            signer,
            credential_with_key,
            Some(mls_group_create_config.clone()),
        )?;
        let dmls_group = Self(group);

        // Move the storage from the temp new epoch to the real new epoch
        let actual_epoch = dmls_group.derive_epoch_id(provider.crypto()).unwrap();
        temp_epoch_provider
            .storage()
            .clone_epoch_data(&actual_epoch)
            .unwrap();

        // Delete the old epoch storage
        temp_epoch_provider.storage().delete_epoch_data().unwrap();

        Ok(dmls_group)
    }

    /// Creates a new [`DmlsGroup`] instance from a [`StagedWelcome`].
    pub fn from_staged_welcome<Provider: OpenDmlsProvider>(
        provider: &Provider,
        staged_welcome: StagedWelcome,
    ) -> Result<Self, WelcomeError<<Provider as OpenMlsProvider>::StorageError>> {
        let ciphersuite = staged_welcome.group_context().ciphersuite();
        let epoch_id_bytes = staged_welcome
            .group_epoch_secrets
            .exporter_secret()
            .derive_exported_secret(
                ciphersuite,
                provider.crypto(),
                "DMLS epoch ID",
                &[],
                ciphersuite.hash_length(),
            )
            .map_err(LibraryError::unexpected_crypto_error)?;
        let epoch_id = DmlsEpoch(epoch_id_bytes);
        let provider = provider.provider_for_epoch(epoch_id.clone());
        let group = staged_welcome.into_group(&provider)?;
        let dmls_group = Self(group);
        Ok(dmls_group)
    }

    /// Join a group by an external commit built on `verifiable_group_info`,
    /// which must carry the ratchet tree. Returns the group, at the epoch
    /// the commit starts and stored in that epoch's partition, and the
    /// commit to send to the members.
    ///
    /// The epoch the commit builds on is one we never held, so no partition
    /// is kept for it. If the tree has a leaf with our signature key, the
    /// commit removes it (a resync).
    pub fn join_by_external_commit<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        verifiable_group_info: VerifiableGroupInfo,
        mls_group_config: &MlsGroupJoinConfig,
        credential_with_key: CredentialWithKey,
    ) -> Result<
        (Self, MlsMessageOut),
        ExternalCommitError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        Self::join_by_external_commit_replacing(
            provider,
            signer,
            verifiable_group_info,
            mls_group_config,
            credential_with_key,
            &|_| false,
        )
    }

    /// [`Self::join_by_external_commit`], with a commit that also removes
    /// the members `replaces` returns `true` for (see
    /// [`MlsGroup::join_by_external_commit_replacing`]).
    pub fn join_by_external_commit_replacing<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        verifiable_group_info: VerifiableGroupInfo,
        mls_group_config: &MlsGroupJoinConfig,
        credential_with_key: CredentialWithKey,
        replaces: &dyn Fn(&crate::prelude::Member) -> bool,
    ) -> Result<
        (Self, MlsMessageOut),
        ExternalCommitError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        Self::join_by_external_commit_as(
            provider,
            signer,
            verifiable_group_info,
            mls_group_config,
            credential_with_key,
            None,
            replaces,
        )
    }

    /// [`Self::join_by_external_commit_replacing`], with a leaf that has
    /// `capabilities`, if given (the default ones otherwise).
    pub fn join_by_external_commit_as<Provider: OpenDmlsProvider>(
        provider: &Provider,
        signer: &impl Signer,
        verifiable_group_info: VerifiableGroupInfo,
        mls_group_config: &MlsGroupJoinConfig,
        credential_with_key: CredentialWithKey,
        capabilities: Option<crate::prelude::Capabilities>,
        replaces: &dyn Fn(&crate::prelude::Member) -> bool,
    ) -> Result<
        (Self, MlsMessageOut),
        ExternalCommitError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        let ciphersuite = verifiable_group_info.ciphersuite();
        let temp_epoch = DmlsEpoch::random(provider.rand(), ciphersuite)
            .map_err(|_| LibraryError::custom("no randomness for a temporary epoch"))?;
        let temp_provider = provider.provider_for_epoch(temp_epoch);
        let join = || -> Result<_, ExternalCommitError<_>> {
            let (mut group, commit, _) = MlsGroup::join_by_external_commit_replacing(
                &temp_provider,
                signer,
                None,
                verifiable_group_info,
                mls_group_config,
                capabilities,
                None,
                &[],
                credential_with_key,
                replaces,
            )?;
            group
                .merge_pending_commit(&temp_provider)
                .map_err(|_| ExternalCommitError::CommitError)?;
            let dmls_group = Self(group);
            let epoch = dmls_group
                .derive_epoch_id(provider.crypto())
                .map_err(|_| LibraryError::custom("no epoch id for the joined epoch"))?;
            temp_provider
                .storage()
                .clone_epoch_data(&epoch)
                .map_err(ExternalCommitError::StorageError)?;
            Ok((dmls_group, commit))
        };
        let joined = join();
        // The temporary partition goes whether or not the join worked: it
        // holds the secrets of the epoch joined.
        let deleted = temp_provider
            .storage()
            .delete_epoch_data()
            .map_err(ExternalCommitError::StorageError);
        let joined = joined?;
        deleted?;
        Ok(joined)
    }

    /// Merge a [StagedCommit] into the group after inspection. As this advances
    /// the epoch of the group, it also clears any pending commits.
    pub fn merge_staged_commit<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        staged_commit: StagedCommit,
    ) -> Result<(), DmlsMergeError<<Provider as OpenMlsProvider>::StorageError>> {
        let old_epoch = self.derive_epoch_id(provider.crypto())?;
        let old_epoch_storage = provider.storage().storage_provider_for_epoch(old_epoch);
        let temp_new_epoch = DmlsEpoch::random(provider.rand(), self.ciphersuite())
            .map_err(|_| LibraryError::custom("no randomness for a temporary epoch id"))
            .map_err(MergeCommitError::LibraryError)?;
        // We clone the data from the old epoch storage to the new epoch
        // storage. This allows us to still process commits that are sent to the
        // old epoch. All we have to do at the end is update the init secret of
        // the old epoch to get the improved FS from the PPRF and discard the
        // pending commit we just merged.

        old_epoch_storage
            .clone_epoch_data(&temp_new_epoch)
            .map_err(MergeCommitError::StorageError)?;

        let temp_new_epoch_storage = provider
            .storage()
            .storage_provider_for_epoch(temp_new_epoch);

        // `init_secret` is `None` when the staged commit represents a
        // self-removal — we're being removed and won't derive a new epoch
        // secret because we can't decrypt anyway. In that case we skip the
        // PPRF puncturing of the old epoch's init_secret (there's nothing
        // to puncture against — we're no longer participating) and just
        // pass the commit through merge_staged_commit_inner to update
        // local state to "inactive".
        let init_secret = staged_commit.init_secret().cloned();

        // All operations are now done on the new epoch storage
        if let Err(error) = self
            .0
            .merge_staged_commit_inner(&temp_new_epoch_storage, staged_commit)
        {
            // Do not leave the half-merged clone behind.
            let _ = temp_new_epoch_storage.delete_epoch_data();
            return Err(error.into());
        }

        if let Some(init_secret) = init_secret {
            // Store the init secret of the old epoch in the old storage
            // (with the PPRF state from the new commit's derivation, which
            // automatically punctures the input that just got consumed —
            // that's where DMLS's forward secrecy lives).
            let mut old_epoch_secrets: GroupEpochSecrets = old_epoch_storage
                .group_epoch_secrets(self.group_id())
                .map_err(MergeCommitError::StorageError)?
                .ok_or_else(|| LibraryError::custom("no epoch secrets in the epoch merged from"))
                .map_err(MergeCommitError::LibraryError)?;
            old_epoch_secrets.set_init_secret(init_secret);
            old_epoch_storage
                .write_group_epoch_secrets(self.group_id(), &old_epoch_secrets)
                .map_err(MergeCommitError::StorageError)?;
        }

        // Clear the pending commit in the old epoch storage by writing
        // the current group state. That is `Inactive` if the commit
        // removed us, which a later reload from the old epoch must see
        // too.
        old_epoch_storage
            .write_group_state(self.group_id(), &self.0.group_state)
            .map_err(MergeCommitError::StorageError)?;

        // If the commit removed us there is no new epoch to move to: an
        // evicted group has no epoch id to derive (and any member can
        // evict us, so this must not panic). The old epoch storage has
        // the `Inactive` state; drop the temporary one.
        if !self.0.is_active() {
            temp_new_epoch_storage
                .delete_epoch_data()
                .map_err(MergeCommitError::StorageError)?;
            return Ok(());
        }

        // Move the storage from the temp new epoch to the real new epoch
        let new_epoch = self.derive_epoch_id(provider.crypto())?;
        temp_new_epoch_storage
            .clone_epoch_data(&new_epoch)
            .map_err(MergeCommitError::StorageError)?;
        // Delete the temporary epoch storage
        temp_new_epoch_storage
            .delete_epoch_data()
            .map_err(MergeCommitError::StorageError)?;

        Ok(())
    }

    /// Merge a pending commit into the group.
    pub fn merge_pending_commit<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
    ) -> Result<(), DmlsMergePendingError<<Provider as OpenMlsProvider>::StorageError>> {
        match &self.0.group_state {
            MlsGroupState::PendingCommit(_) => {
                let old_state = mem::replace(&mut self.0.group_state, MlsGroupState::Operational);
                if let MlsGroupState::PendingCommit(pending_commit_state) = old_state {
                    self.merge_staged_commit(provider, (*pending_commit_state).into())?;
                }
                Ok(())
            }
            MlsGroupState::Inactive => Err(MlsGroupStateError::UseAfterEviction)?,
            MlsGroupState::Operational => Ok(()),
        }
    }

    /// Derive the current epoch id of this group.
    pub fn derive_epoch_id<Provider: OpenMlsCrypto>(
        &self,
        provider: &Provider,
    ) -> Result<DmlsEpoch, ExportSecretError> {
        let bytes = self.0.export_secret(
            provider,
            "DMLS epoch ID",
            &[],
            self.0.ciphersuite().hash_length(),
        )?;
        Ok(DmlsEpoch(bytes))
    }

    /// Returns the group state of the group with the given group id for the
    /// given epoch.
    pub fn load_for_epoch<Provider: DmlsStorageProvider>(
        storage: &Provider,
        epoch: DmlsEpoch,
        group_id: &GroupId,
    ) -> Option<Self> {
        let provider = storage.storage_provider_for_epoch(epoch);
        MlsGroup::load(&provider, group_id).unwrap().map(Self)
    }

    /// See [`MlsGroup::compact_message_secrets`]. `provider` is the one for
    /// this group's epoch.
    pub fn compact_message_secrets<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
    ) -> Result<(), MergeCommitError<Provider::StorageError>> {
        self.0.compact_message_secrets(provider)
    }

    /// See [`MlsGroup::prune_message_secrets`]. `provider` is the one for
    /// this group's epoch.
    pub fn prune_message_secrets<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
    ) -> Result<(), Provider::StorageError> {
        self.0.prune_message_secrets(provider)
    }
}
