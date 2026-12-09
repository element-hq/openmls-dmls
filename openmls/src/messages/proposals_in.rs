//! # Proposals
//!
//! This module defines all the different types of Proposals.

use crate::{
    ciphersuite::{hash_ref::ProposalRef, signable::Verifiable},
    credentials::CredentialWithKey,
    framing::SenderContext,
    group::errors::ValidationError,
    key_packages::*,
    treesync::node::leaf_node::{LeafNodeIn, TreePosition, VerifiableLeafNode},
    versions::ProtocolVersion,
};

use openmls_traits::{crypto::OpenMlsCrypto, types::Ciphersuite};
use serde::{Deserialize, Serialize};
use tls_codec::{TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize};

use super::{
    proposals::{
        AddProposal, AppAckProposal, ExternalInitProposal, GroupContextExtensionProposal,
        PreSharedKeyProposal, Proposal, ProposalOrRef, ProposalType, ReInitProposal,
        RemoveProposal, UpdateOtherProposal, UpdateProposal,
    },
    CustomProposal,
};

use crate::binary_tree::array_representation::LeafNodeIndex;

/// Proposal.
///
/// This `enum` contains the different proposals in its variants.
///
/// ```c
/// // draft-ietf-mls-protocol-17
/// struct {
///     ProposalType msg_type;
///     select (Proposal.msg_type) {
///         case add:                      Add;
///         case update:                   Update;
///         case remove:                   Remove;
///         case psk:                      PreSharedKey;
///         case reinit:                   ReInit;
///         case external_init:            ExternalInit;
///         case group_context_extensions: GroupContextExtensions;
///     };
/// } Proposal;
/// ```
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
#[repr(u16)]
pub enum ProposalIn {
    Add(AddProposalIn),
    Update(UpdateProposalIn),
    Remove(RemoveProposal),
    PreSharedKey(PreSharedKeyProposal),
    ReInit(ReInitProposal),
    ExternalInit(ExternalInitProposal),
    GroupContextExtensions(GroupContextExtensionProposal),
    // # Extensions
    // TODO(#916): `AppAck` is not in draft-ietf-mls-protocol-17 but
    //             was moved to `draft-ietf-mls-extensions-00`.
    AppAck(AppAckProposal),
    // A SelfRemove proposal is an empty struct.
    SelfRemove,
    /// Decentralised MLS: see [`UpdateOtherProposal`].
    UpdateOther(UpdateOtherProposalIn),
    Custom(CustomProposal),
}

impl ProposalIn {
    /// Returns the proposal type.
    pub fn proposal_type(&self) -> ProposalType {
        match self {
            ProposalIn::Add(_) => ProposalType::Add,
            ProposalIn::Update(_) => ProposalType::Update,
            ProposalIn::Remove(_) => ProposalType::Remove,
            ProposalIn::PreSharedKey(_) => ProposalType::PreSharedKey,
            ProposalIn::ReInit(_) => ProposalType::Reinit,
            ProposalIn::ExternalInit(_) => ProposalType::ExternalInit,
            ProposalIn::GroupContextExtensions(_) => ProposalType::GroupContextExtensions,
            ProposalIn::AppAck(_) => ProposalType::AppAck,
            ProposalIn::SelfRemove => ProposalType::SelfRemove,
            ProposalIn::UpdateOther(_) => ProposalType::UpdateOther,
            ProposalIn::Custom(custom_proposal) => {
                ProposalType::Custom(custom_proposal.proposal_type())
            }
        }
    }

    /// Indicates whether a Commit containing this [ProposalIn] requires a path.
    pub fn is_path_required(&self) -> bool {
        self.proposal_type().is_path_required()
    }

    /// Returns a [`Proposal`] after successful validation.
    pub(crate) fn validate(
        self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        sender_context: Option<SenderContext>,
        protocol_version: ProtocolVersion,
    ) -> Result<Proposal, ValidationError> {
        Ok(match self {
            ProposalIn::Add(add) => {
                Proposal::Add(add.validate(crypto, protocol_version, ciphersuite)?)
            }
            ProposalIn::Update(update) => {
                let sender_context =
                    sender_context.ok_or(ValidationError::CommitterIncludedOwnUpdate)?;
                Proposal::Update(update.validate(crypto, ciphersuite, sender_context)?)
            }
            ProposalIn::Remove(remove) => Proposal::Remove(remove),
            ProposalIn::PreSharedKey(psk) => Proposal::PreSharedKey(psk),
            ProposalIn::ReInit(reinit) => Proposal::ReInit(reinit),
            ProposalIn::ExternalInit(external_init) => Proposal::ExternalInit(external_init),
            ProposalIn::GroupContextExtensions(group_context_extension) => {
                Proposal::GroupContextExtensions(group_context_extension)
            }
            ProposalIn::AppAck(app_ack) => Proposal::AppAck(app_ack),
            ProposalIn::SelfRemove => Proposal::SelfRemove,
            ProposalIn::UpdateOther(update_other) => {
                let sender_context =
                    sender_context.ok_or(ValidationError::InvalidSenderType)?;
                Proposal::UpdateOther(update_other.validate(crypto, ciphersuite, sender_context)?)
            }
            ProposalIn::Custom(custom) => Proposal::Custom(custom),
        })
    }
}

/// Add Proposal.
///
/// An Add proposal requests that a client with a specified [`KeyPackage`] be added to the group.
///
/// ```c
/// // draft-ietf-mls-protocol-17
/// struct {
///     KeyPackage key_package;
/// } Add;
/// ```
#[derive(
    Debug,
    PartialEq,
    Clone,
    Serialize,
    Deserialize,
    TlsSerialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSize,
)]
pub struct AddProposalIn {
    key_package: KeyPackageIn,
}

impl AddProposalIn {
    pub(crate) fn unverified_credential(&self) -> CredentialWithKey {
        self.key_package.unverified_credential()
    }

    /// Returns a [`AddProposal`] after successful validation.
    pub(crate) fn validate(
        self,
        crypto: &impl OpenMlsCrypto,
        protocol_version: ProtocolVersion,
        ciphersuite: Ciphersuite,
    ) -> Result<AddProposal, ValidationError> {
        let key_package = self.key_package.validate(crypto, protocol_version)?;
        // Verify that the ciphersuite is valid
        if key_package.ciphersuite() != ciphersuite {
            return Err(ValidationError::InvalidAddProposalCiphersuite);
        }
        Ok(AddProposal { key_package })
    }
}

/// Update Proposal.
///
/// An Update proposal is a similar mechanism to [`AddProposalIn`] with the distinction that it
/// replaces the sender's leaf node instead of adding a new leaf to the tree.
///
/// ```c
/// // draft-ietf-mls-protocol-17
/// struct {
///     LeafNode leaf_node;
/// } Update;
/// ```
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Serialize,
    Deserialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
)]
pub struct UpdateProposalIn {
    leaf_node: LeafNodeIn,
}

impl UpdateProposalIn {
    /// Returns a [`UpdateProposal`] after successful validation.
    pub(crate) fn validate(
        self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        sender_context: SenderContext,
    ) -> Result<UpdateProposal, ValidationError> {
        let leaf_node = match self.leaf_node.into_verifiable_leaf_node() {
            VerifiableLeafNode::Update(mut leaf_node) => {
                let tree_position = match sender_context {
                    SenderContext::Member((group_id, leaf_index)) => {
                        TreePosition::new(group_id, leaf_index)
                    }
                    _ => return Err(ValidationError::InvalidSenderType),
                };
                leaf_node.add_tree_position(tree_position);
                let pk = &leaf_node
                    .signature_key()
                    .clone()
                    .into_signature_public_key_enriched(ciphersuite.signature_algorithm());

                leaf_node
                    .verify(crypto, pk)
                    .map_err(|_| ValidationError::InvalidLeafNodeSignature)?
            }
            _ => return Err(ValidationError::InvalidLeafNodeSourceType),
        };

        Ok(UpdateProposal { leaf_node })
    }
}

/// UpdateOther Proposal (incoming/unverified).
///
/// A UpdateOther proposal is a Decentralised MLS extension that replaces the
/// [`LeafNode`] of a different member (not the sender), in place, using a
/// freshly-signed leaf produced by that owner. See [`UpdateOtherProposal`].
///
/// ```c
/// struct {
///     uint32 member;
///     LeafNode leaf_node;
/// } UpdateOther;
/// ```
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Serialize,
    Deserialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
)]
pub struct UpdateOtherProposalIn {
    member: LeafNodeIndex,
    leaf_node: LeafNodeIn,
}

impl UpdateOtherProposalIn {
    /// Returns the target leaf index of this proposal — i.e. the position
    /// in the tree whose leaf will be replaced (NOT the sender's leaf).
    /// Used by `MlsGroup::read_decryption_keypairs` to identify proposals
    /// targeting our own leaf so we can pre-load the corresponding HPKE
    /// keypair for path decryption.
    pub(crate) fn member(&self) -> LeafNodeIndex {
        self.member
    }

    /// Returns the encryption key of the new leaf-node carried by this
    /// proposal, peeked from inside the `LeafNodeIn` envelope without
    /// running the full validation. The key is just a public value; safe
    /// to surface unconditionally.
    pub(crate) fn leaf_node_encryption_key(
        &self,
    ) -> &crate::treesync::node::encryption_keys::EncryptionKey {
        self.leaf_node.encryption_key()
    }

    /// Returns a [`UpdateOtherProposal`] after successful validation.
    ///
    /// Validates that the embedded leaf node is signed by its claimed owner at
    /// the targeted leaf index. The leaf may carry either
    /// [`crate::treesync::node::leaf_node::LeafNodeSource::Update`] (the
    /// owner published it as an explicit Update proposal) or
    /// [`crate::treesync::node::leaf_node::LeafNodeSource::Commit`] (the
    /// resolver lifted it from a peer's self-update commit in a non-base
    /// extremity — the common DMLS fork-merge case). Other sources
    /// (`KeyPackage`) are rejected: a KeyPackage-source leaf wasn't signed
    /// for any specific tree position so the binding wouldn't be meaningful.
    ///
    /// DMLS-layer freshness invariants — that the proposed leaf's
    /// [`crate::extensions::GenerationExtension`] strictly exceeds the
    /// generation of the leaf it is replacing, and that the embedded `group_id`
    /// matches the group the commit is targeting — are enforced by the
    /// application layer (e.g. a DMLS group wrapper), not at protocol level.
    pub(crate) fn validate(
        self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        sender_context: SenderContext,
    ) -> Result<UpdateOtherProposal, ValidationError> {
        let (group_id, sender_leaf_index) = match &sender_context {
            SenderContext::Member((gid, idx)) => (gid.clone(), *idx),
            SenderContext::ExternalCommit((gid, idx)) => (gid.clone(), *idx),
        };

        // UpdateOther updates another member's leaf. Aimed at the sender's
        // own it would be an Update that escapes the rule that a committer
        // must not include one of its own (ValSem110/111), which is
        // enforced for `ProposalIn::Update` only.
        if self.member == sender_leaf_index {
            return Err(ValidationError::UpdateOtherTargetsSender);
        }

        let leaf_node = match self.leaf_node.into_verifiable_leaf_node() {
            VerifiableLeafNode::Update(mut leaf_node) => {
                leaf_node.add_tree_position(TreePosition::new(group_id, self.member));
                let pk = leaf_node
                    .signature_key()
                    .clone()
                    .into_signature_public_key_enriched(ciphersuite.signature_algorithm());
                leaf_node
                    .verify(crypto, &pk)
                    .map_err(|_| ValidationError::InvalidLeafNodeSignature)?
            }
            VerifiableLeafNode::Commit(mut leaf_node) => {
                // Same binding logic as the Update branch — we just take a
                // Commit-source leaf as a different but-equally-valid carrier
                // of "this owner authorised this leaf for this position".
                leaf_node.add_tree_position(TreePosition::new(group_id, self.member));
                let pk = leaf_node
                    .signature_key()
                    .clone()
                    .into_signature_public_key_enriched(ciphersuite.signature_algorithm());
                leaf_node
                    .verify(crypto, &pk)
                    .map_err(|_| ValidationError::InvalidLeafNodeSignature)?
            }
            _ => return Err(ValidationError::InvalidLeafNodeSourceType),
        };

        Ok(UpdateOtherProposal {
            member: self.member,
            leaf_node,
        })
    }
}

// Crate-only types

/// Type of Proposal, either by value or by reference.
#[derive(
    Debug,
    PartialEq,
    Clone,
    Serialize,
    Deserialize,
    TlsSerialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSize,
)]
#[repr(u8)]
#[allow(missing_docs)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum ProposalOrRefIn {
    #[tls_codec(discriminant = 1)]
    Proposal(ProposalIn),
    Reference(ProposalRef),
}

impl ProposalOrRefIn {
    /// Returns a [`ProposalOrRef`] after successful validation.
    ///
    /// `sender_context` carries the commit's sender info when this
    /// `ProposalOrRefIn` is being validated as part of an inline-in-commit
    /// proposal list. Used by the [`crate::messages::proposals::UpdateOtherProposal`]
    /// DMLS extension, whose validator needs the commit's `group_id` to
    /// bind the LeafNode signature to the right tree position.
    ///
    /// NB: upstream openmls hardcodes `None` here, which is also how it
    /// encodes the MLS spec invariant that an [`ProposalIn::Update`]
    /// proposal appearing inline in a commit is always invalid (MLS valsem
    /// 110 / 111: "the committer must not include their own update
    /// proposal"). The `Update` arm of [`ProposalIn::validate`] relies on
    /// `sender_context.ok_or(...)` to short-circuit with
    /// [`ValidationError::CommitterIncludedOwnUpdate`] for exactly that
    /// case. So we must preserve `None` for [`ProposalIn::Update`] (and
    /// every other non-UpdateOther variant) — only [`ProposalIn::UpdateOther`]
    /// gets the threaded sender_context.
    pub(crate) fn validate(
        self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        sender_context: Option<SenderContext>,
        protocol_version: ProtocolVersion,
    ) -> Result<ProposalOrRef, ValidationError> {
        Ok(match self {
            ProposalOrRefIn::Proposal(proposal_in) => {
                let sc_for_validation = match &proposal_in {
                    ProposalIn::UpdateOther(_) => sender_context,
                    _ => None,
                };
                ProposalOrRef::Proposal(
                    proposal_in.validate(
                        crypto,
                        ciphersuite,
                        sc_for_validation,
                        protocol_version,
                    )?,
                )
            }
            ProposalOrRefIn::Reference(reference) => ProposalOrRef::Reference(reference),
        })
    }
}

// The following `From` implementation breaks abstraction layers and MUST
// NOT be made available outside of tests or "test-utils".
#[cfg(any(feature = "test-utils", test))]
impl From<AddProposalIn> for crate::messages::proposals::AddProposal {
    fn from(value: AddProposalIn) -> Self {
        Self {
            key_package: value.key_package.into(),
        }
    }
}

impl From<crate::messages::proposals::AddProposal> for AddProposalIn {
    fn from(value: crate::messages::proposals::AddProposal) -> Self {
        Self {
            key_package: value.key_package.into(),
        }
    }
}

// The following `From` implementation( breaks abstraction layers and MUST
// NOT be made available outside of tests or "test-utils".
#[cfg(any(feature = "test-utils", test))]
impl From<UpdateProposalIn> for crate::messages::proposals::UpdateProposal {
    fn from(value: UpdateProposalIn) -> Self {
        Self {
            leaf_node: value.leaf_node.into(),
        }
    }
}

#[cfg(any(feature = "test-utils", test))]
impl From<UpdateOtherProposalIn> for crate::messages::proposals::UpdateOtherProposal {
    fn from(value: UpdateOtherProposalIn) -> Self {
        Self {
            member: value.member,
            leaf_node: value.leaf_node.into(),
        }
    }
}

impl From<crate::messages::proposals::UpdateOtherProposal> for UpdateOtherProposalIn {
    fn from(value: crate::messages::proposals::UpdateOtherProposal) -> Self {
        Self {
            member: value.member,
            leaf_node: value.leaf_node.into(),
        }
    }
}

impl From<crate::messages::proposals::UpdateProposal> for UpdateProposalIn {
    fn from(value: crate::messages::proposals::UpdateProposal) -> Self {
        Self {
            leaf_node: value.leaf_node.into(),
        }
    }
}

#[cfg(any(feature = "test-utils", test))]
impl From<ProposalIn> for crate::messages::proposals::Proposal {
    fn from(proposal: ProposalIn) -> Self {
        match proposal {
            ProposalIn::Add(add) => Self::Add(add.into()),
            ProposalIn::Update(update) => Self::Update(update.into()),
            ProposalIn::Remove(remove) => Self::Remove(remove),
            ProposalIn::PreSharedKey(psk) => Self::PreSharedKey(psk),
            ProposalIn::ReInit(reinit) => Self::ReInit(reinit),
            ProposalIn::ExternalInit(external_init) => Self::ExternalInit(external_init),
            ProposalIn::GroupContextExtensions(group_context_extension) => {
                Self::GroupContextExtensions(group_context_extension)
            }
            ProposalIn::AppAck(app_ack) => Self::AppAck(app_ack),
            ProposalIn::SelfRemove => Self::SelfRemove,
            ProposalIn::UpdateOther(update_other) => Self::UpdateOther(update_other.into()),
            ProposalIn::Custom(other) => Self::Custom(other),
        }
    }
}

impl From<crate::messages::proposals::Proposal> for ProposalIn {
    fn from(proposal: crate::messages::proposals::Proposal) -> Self {
        match proposal {
            Proposal::Add(add) => Self::Add(add.into()),
            Proposal::Update(update) => Self::Update(update.into()),
            Proposal::Remove(remove) => Self::Remove(remove),
            Proposal::PreSharedKey(psk) => Self::PreSharedKey(psk),
            Proposal::ReInit(reinit) => Self::ReInit(reinit),
            Proposal::ExternalInit(external_init) => Self::ExternalInit(external_init),
            Proposal::GroupContextExtensions(group_context_extension) => {
                Self::GroupContextExtensions(group_context_extension)
            }
            Proposal::AppAck(app_ack) => Self::AppAck(app_ack),
            Proposal::SelfRemove => Self::SelfRemove,
            Proposal::UpdateOther(update_other) => Self::UpdateOther(update_other.into()),
            Proposal::Custom(other) => Self::Custom(other),
        }
    }
}

#[cfg(any(feature = "test-utils", test))]
impl From<ProposalOrRefIn> for crate::messages::proposals::ProposalOrRef {
    fn from(proposal: ProposalOrRefIn) -> Self {
        match proposal {
            ProposalOrRefIn::Proposal(proposal) => Self::Proposal(proposal.into()),
            ProposalOrRefIn::Reference(reference) => Self::Reference(reference),
        }
    }
}

impl From<crate::messages::proposals::ProposalOrRef> for ProposalOrRefIn {
    fn from(proposal: crate::messages::proposals::ProposalOrRef) -> Self {
        match proposal {
            crate::messages::proposals::ProposalOrRef::Proposal(proposal) => {
                Self::Proposal(proposal.into())
            }
            crate::messages::proposals::ProposalOrRef::Reference(reference) => {
                Self::Reference(reference)
            }
        }
    }
}
