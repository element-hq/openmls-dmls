//! This module contains wrapper functions around the [`MlsGroup`] API.

use openmls_traits::{dmls_traits::OpenDmlsProvider, signatures::Signer};
use thiserror::Error;

#[cfg(doc)]
use crate::group::mls_group::MlsGroup;

use crate::{
    binary_tree::array_representation::LeafNodeIndex,
    framing::{MlsMessageBodyIn, MlsMessageOut, ProcessedMessage, ProtocolMessage},
    group::{
        dmls::dmls_message::{DmlsMessageIn, DmlsMessageOut},
        AddMembersError, CreateMessageError, ProcessMessageError, RemoveMembersError,
        SelfUpdateError,
    },
    messages::proposals::{Proposal, UpdateOtherProposal},
    prelude::{group_info::GroupInfo, KeyPackage, LeafNodeParameters, Welcome},
    storage::OpenMlsProvider,
};

use super::dmls_group::DmlsGroup;

/// Contains the messages that are produced by committing.
#[derive(Debug, Clone)]
pub struct DmlsCommitMessageBundle {
    /// The DMLS message that contains the epoch and the MLS message.
    pub dmls_message: DmlsMessageOut,
    /// The welcome message that is produced by the commit.
    pub welcome: Option<Welcome>,
    /// The group info that is produced by the commit.
    pub group_info: Option<GroupInfo>,
}

/// An operation for devices that share a leaf ("siblings") failed.
#[derive(Debug, Error)]
#[error("sibling device operation failed")]
pub struct SiblingError;

/// Error processing a DMLS message.
#[derive(Debug, Error)]
pub enum ProcessDmlsMessageError<StorageError> {
    /// DMLS message does not contain Public or Private MLS message.
    #[error("DMLS message does not contain Public or Private MLS message.")]
    IncompatibleMessageType,
    /// Error loading DMLS group state.
    #[error("Error loading DMLS group state: {0}")]
    StorageError(StorageError),
    /// Error processing the MLS message.
    #[error("Error processing MLS message: {0}")]
    ProcessMessageError(#[from] ProcessMessageError),
}

impl DmlsGroup {
    /// The epoch id, or `UseAfterEviction`: an evicted group can export
    /// nothing, and any member can evict us, so this must not panic.
    fn epoch_id_unless_evicted(
        &self,
        crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    ) -> Result<openmls_traits::dmls_traits::DmlsEpoch, crate::group::MlsGroupStateError> {
        self.derive_epoch_id(crypto)
            .map_err(|_| crate::group::MlsGroupStateError::UseAfterEviction)
    }

    /// Declare that this device shares the group's leaf with sibling
    /// devices, and the slot it sends from: below [`SLOTS`](super::SLOTS)
    /// and unique among them, or [`LISTEN`](super::LISTEN) if it has none
    /// yet. Stored in the group's configuration. A device that takes over a
    /// copy of another's state must call this before anything else: two
    /// devices sending from one slot would use the same keys and nonces.
    pub fn set_sibling_slot<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        slot: u8,
    ) -> Result<(), SiblingError> {
        if slot >= crate::tree::secret_tree::SLOTS && slot != crate::tree::secret_tree::LISTEN {
            return Err(SiblingError);
        }
        let epoch = self
            .epoch_id_unless_evicted(provider.crypto())
            .map_err(|_| SiblingError)?;
        let provider = provider.provider_for_epoch(epoch);
        let mut config = self.0.configuration().clone();
        config.sibling_slot = Some(slot);
        self.0
            .set_configuration(provider.storage(), &config)
            .map_err(|_| SiblingError)
    }

    /// The serialised key pair of our leaf as of this epoch, for the
    /// sibling devices that share the leaf: with it they can process the
    /// commit that brought the leaf in (see [`Self::import_leaf_key`]). It
    /// is a private key: only ever transfer it encrypted, and erase it
    /// after use.
    pub fn export_leaf_key<Provider: OpenDmlsProvider>(
        &self,
        provider: &Provider,
    ) -> Result<Vec<u8>, SiblingError> {
        let epoch = self
            .epoch_id_unless_evicted(provider.crypto())
            .map_err(|_| SiblingError)?;
        let provider = provider.provider_for_epoch(epoch);
        let leaf = self.0.own_leaf().ok_or(SiblingError)?;
        self.0
            .read_epoch_keypairs(provider.storage())
            .map_err(|_| SiblingError)?
            .into_iter()
            .find(|pair| pair.public_key() == leaf.encryption_key())
            .and_then(|pair| tls_codec::Serialize::tls_serialize_detached(&pair).ok())
            .ok_or(SiblingError)
    }

    /// Store a leaf key pair a sibling exported with
    /// [`Self::export_leaf_key`]. A commit from our own leaf that brings in
    /// that key can then be processed like anyone else's.
    pub fn import_leaf_key<Provider: OpenDmlsProvider>(
        provider: &Provider,
        key: &[u8],
    ) -> Result<(), SiblingError> {
        let pair = <crate::treesync::node::encryption_keys::EncryptionKeyPair as tls_codec::Deserialize>::tls_deserialize_exact(key)
            .map_err(|_| SiblingError)?;
        pair.write(provider.storage()).map_err(|_| SiblingError)
    }

    /// Add members to the group.
    pub fn add_members<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        key_packages: &[KeyPackage],
    ) -> Result<
        (DmlsMessageOut, MlsMessageOut, Option<GroupInfo>),
        AddMembersError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch.clone());
        let (mls_message, welcome, group_info) =
            self.0.add_members(&provider, signer, key_packages)?;
        let dmls_message = DmlsMessageOut {
            epoch,
            message: mls_message,
        };
        Ok((dmls_message, welcome, group_info))
    }

    /// Remove members from the group by leaf index. Mirrors
    /// [`Self::add_members`] but for the Remove side.
    #[allow(clippy::type_complexity)]
    pub fn remove_members<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        members: &[LeafNodeIndex],
    ) -> Result<
        (DmlsMessageOut, Option<MlsMessageOut>, Option<GroupInfo>),
        RemoveMembersError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch.clone());
        let (mls_message, welcome, group_info) =
            self.0.remove_members(&provider, signer, members)?;
        let dmls_message = DmlsMessageOut {
            epoch,
            message: mls_message,
        };
        Ok((dmls_message, welcome, group_info))
    }

    /// Load the correct group and process a message.
    pub fn process_message<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        message: DmlsMessageIn,
    ) -> Result<
        ProcessedMessage,
        ProcessDmlsMessageError<<Provider as OpenMlsProvider>::StorageError>,
    > {
        let DmlsMessageIn { epoch, message } = message;
        let protocol_message: ProtocolMessage = match message.body {
            MlsMessageBodyIn::PublicMessage(public_message_in) => public_message_in.into(),
            MlsMessageBodyIn::PrivateMessage(private_message_in) => private_message_in.into(),
            _ => {
                return Err(ProcessDmlsMessageError::IncompatibleMessageType);
            }
        };
        let provider = provider.provider_for_epoch(epoch);
        Ok(self.0.process_message(&provider, protocol_message)?)
    }

    /// DMLS wrapper around the [`MlsGroup::self_update`] function.
    pub fn self_update<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<DmlsCommitMessageBundle, SelfUpdateError<<Provider as OpenMlsProvider>::StorageError>>
    {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch.clone());
        let (message, welcome, group_info) = self
            .0
            .self_update(&provider, signer, leaf_node_parameters)?
            .into_contents();
        let dmls_message = DmlsMessageOut { epoch, message };
        Ok(DmlsCommitMessageBundle {
            dmls_message,
            welcome,
            group_info,
        })
    }

    /// Clear a pending commit
    pub fn clear_pending_commit<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
    ) -> Result<(), <Provider as OpenMlsProvider>::StorageError> {
        // An evicted group has no epoch id and nothing pending.
        let Ok(epoch) = self.derive_epoch_id(provider.crypto()) else {
            return Ok(());
        };
        let provider = provider.provider_for_epoch(epoch.clone());
        self.0.clear_pending_commit(provider.storage())?;
        Ok(())
    }

    /// Build a fork-resolving commit that imports a set of [`UpdateOtherProposal`]s
    /// from other extremities while also refreshing the committer's own leaf.
    ///
    /// This is the openmls-phnx-side primitive that the DMLS application uses
    /// in `resolve()`'s multi-extremity path: each `UpdateOtherProposal`
    /// carries a `LeafNode` the resolver observed in a non-base extremity for
    /// some member; the commit batches them all together, applies them to the
    /// base extremity's tree in place via the matching dispatch in
    /// `apply_proposals.rs`, and emits a new merger epoch.
    ///
    /// The committer's own leaf is rotated in the same commit (a self-update)
    /// to add fresh entropy and to give a valid `UpdatePath` for the resulting
    /// tree; this matches the DMLS "resolve always self-updates" pattern.
    pub fn commit_with_update_others<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        update_others: Vec<UpdateOtherProposal>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<DmlsCommitMessageBundle, SelfUpdateError<<Provider as OpenMlsProvider>::StorageError>>
    {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch.clone());

        // Build a commit on the inner MlsGroup using its commit_builder API:
        // - add_proposals: our inline UpdateOther proposals
        // - leaf_node_parameters: caller-supplied (used by DMLS fork-merge
        //   resolvers to carry a bumped `GenerationExtension` on the
        //   resolver's own leaf alongside the UpdateOther flock; default
        //   `LeafNodeParameters::default()` is fine when no Generation
        //   tracking is needed)
        // - consume_proposal_store(false): we want ONLY our inline proposals
        let bundle = self
            .0
            .commit_builder()
            .add_proposals(update_others.into_iter().map(Proposal::UpdateOther))
            .leaf_node_parameters(leaf_node_parameters)
            .consume_proposal_store(false)
            .load_psks(provider.storage())?
            .build(provider.rand(), provider.crypto(), signer, |_| true)?
            .stage_commit(&provider)?;

        let (message, welcome, group_info) = bundle.into_contents();
        let dmls_message = DmlsMessageOut { epoch, message };
        Ok(DmlsCommitMessageBundle {
            dmls_message,
            welcome,
            group_info,
        })
    }

    /// Build a single fork-resolving / membership-changing commit that may
    /// include any combination of Add proposals, Remove proposals, and
    /// UpdateOther proposals, while also refreshing the committer's own
    /// leaf.
    ///
    /// More general counterpart to [`Self::commit_with_update_others`]:
    /// where that takes only UpdateOther proposals, this also accepts
    /// `key_packages_to_add` (one new member per element) and
    /// `leaf_indices_to_remove` (one member removed per element). Used by
    /// the DMLS policy layer's `resolve()` to atomically apply
    /// any queued add_member / remove_member calls plus any fork-merge
    /// UpdateOther proposals — all in one commit, one new MLS epoch.
    ///
    /// Welcomes are bundled into a single `MlsMessageOut` (one Welcome
    /// envelope covering all invitees, as openmls always returns).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_with_membership_changes<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        key_packages_to_add: Vec<KeyPackage>,
        leaf_indices_to_remove: Vec<LeafNodeIndex>,
        update_others: Vec<UpdateOtherProposal>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<DmlsCommitMessageBundle, SelfUpdateError<<Provider as OpenMlsProvider>::StorageError>>
    {
        self.commit_changing_signer(
            provider,
            signer,
            key_packages_to_add,
            leaf_indices_to_remove,
            update_others,
            leaf_node_parameters,
            None,
        )
    }

    /// [`Self::commit_with_membership_changes`], which also moves our leaf
    /// to `new_signer`'s credential and signature key, if given: the commit
    /// is signed by `signer` (the key the leaf has now), the new leaf node
    /// by the new one.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_changing_signer<Provider: OpenDmlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        signer: &S,
        key_packages_to_add: Vec<KeyPackage>,
        leaf_indices_to_remove: Vec<LeafNodeIndex>,
        update_others: Vec<UpdateOtherProposal>,
        leaf_node_parameters: LeafNodeParameters,
        new_signer: Option<crate::credentials::NewSignerBundle<'_, S>>,
    ) -> Result<DmlsCommitMessageBundle, SelfUpdateError<<Provider as OpenMlsProvider>::StorageError>>
    {
        self.commit_changing_context(
            provider,
            signer,
            key_packages_to_add,
            leaf_indices_to_remove,
            update_others,
            leaf_node_parameters,
            new_signer,
            None,
        )
    }

    /// [`Self::commit_changing_signer`], which also replaces the group
    /// context's extensions with `context`, if given (a
    /// GroupContextExtensions proposal in the commit).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_changing_context<Provider: OpenDmlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        signer: &S,
        key_packages_to_add: Vec<KeyPackage>,
        leaf_indices_to_remove: Vec<LeafNodeIndex>,
        update_others: Vec<UpdateOtherProposal>,
        leaf_node_parameters: LeafNodeParameters,
        new_signer: Option<crate::credentials::NewSignerBundle<'_, S>>,
        context: Option<crate::extensions::Extensions>,
    ) -> Result<DmlsCommitMessageBundle, SelfUpdateError<<Provider as OpenMlsProvider>::StorageError>>
    {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch.clone());

        // Build via commit_builder so all proposal types coexist in one
        // commit. consume_proposal_store(false): only our inline proposals.
        // force_self_update(true) matches MlsGroup::add_members's default —
        // always rotate the committer's leaf alongside membership changes
        // (gives the resulting tree a valid UpdatePath even for add-only
        // commits and supplies fresh entropy on every commit, matching the
        // DMLS "every resolve self-updates" pattern).
        let builder = self
            .0
            .commit_builder()
            .propose_adds(key_packages_to_add)
            .propose_removals(leaf_indices_to_remove)
            .add_proposals(update_others.into_iter().map(Proposal::UpdateOther));
        let builder = match context {
            Some(context) => builder.propose_group_context_extensions(context),
            None => builder,
        };
        let bundle = builder
            .leaf_node_parameters(leaf_node_parameters)
            .consume_proposal_store(false)
            .force_self_update(true)
            .load_psks(provider.storage())?;
        let bundle = match new_signer {
            Some(new_signer) => bundle.build_with_new_signer(
                provider.rand(),
                provider.crypto(),
                signer,
                new_signer,
                |_| true,
            )?,
            None => bundle.build(provider.rand(), provider.crypto(), signer, |_| true)?,
        }
        .stage_commit(&provider)?;

        let (message, welcome, group_info) = bundle.into_contents();
        let dmls_message = DmlsMessageOut { epoch, message };
        Ok(DmlsCommitMessageBundle {
            dmls_message,
            welcome,
            group_info,
        })
    }

    /// Encrypt an application message under the current DMLS epoch.
    ///
    /// Wrapper around [`MlsGroup::create_message`] that routes through the
    /// epoch-partitioned storage provider — same pattern as
    /// [`Self::self_update`] and [`Self::add_members`]. The application
    /// message itself is *not* wrapped in [`DmlsMessageOut`] (only commits /
    /// welcomes are), so the caller must convey the current epoch ID
    /// separately on the wire if the receiving end needs it to load the
    /// right epoch's storage slice.
    pub fn create_message<Provider: OpenDmlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        message: &[u8],
    ) -> Result<MlsMessageOut, CreateMessageError> {
        let epoch = self.epoch_id_unless_evicted(provider.crypto())?;
        let provider = provider.provider_for_epoch(epoch);
        self.0.create_message(&provider, signer, message)
    }
}
