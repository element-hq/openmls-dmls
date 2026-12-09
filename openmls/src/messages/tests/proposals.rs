use tls_codec::{Deserialize, Serialize};

use crate::{
    binary_tree::LeafNodeIndex,
    ciphersuite::hash_ref::ProposalRef,
    messages::{
        proposals::{Proposal, ProposalOrRef, RemoveProposal},
        proposals_in::ProposalOrRefIn,
    },
};

/// This test encodes and decodes the `ProposalOrRef` struct and makes sure the
/// decoded values are the same as the original
#[openmls_test::openmls_test]
fn proposals_codec() {
    // Proposal

    let remove_proposal = RemoveProposal {
        removed: LeafNodeIndex::new(72549),
    };
    let proposal = Proposal::Remove(remove_proposal);
    let proposal_or_ref = ProposalOrRef::Proposal(proposal.clone());
    let encoded = proposal_or_ref
        .tls_serialize_detached()
        .expect("An unexpected error occurred.");
    let decoded = ProposalOrRefIn::tls_deserialize(&mut encoded.as_slice())
        .expect("An unexpected error occurred.");

    assert_eq!(proposal_or_ref, decoded.into());

    // Reference

    let reference = ProposalRef::from_raw_proposal(ciphersuite, provider.crypto(), &proposal)
        .expect("An unexpected error occurred.");
    let proposal_or_ref = ProposalOrRef::Reference(reference);
    let encoded = proposal_or_ref
        .tls_serialize_detached()
        .expect("An unexpected error occurred.");
    let decoded = ProposalOrRefIn::tls_deserialize(&mut encoded.as_slice())
        .expect("An unexpected error occurred.");

    assert_eq!(proposal_or_ref, decoded.into());
}

/// An UpdateOther proposal that targets its sender's own leaf is rejected.
#[openmls_test::openmls_test]
fn update_other_must_not_target_its_sender() {
    use crate::{
        credentials::test_utils::new_credential,
        framing::validation::SenderContext,
        group::{errors::ValidationError, GroupId},
        key_packages::KeyPackage,
        messages::{proposals::UpdateOtherProposal, proposals_in::UpdateOtherProposalIn},
    };

    let (credential, signer) =
        new_credential(provider, b"Alice", ciphersuite.signature_algorithm());
    let leaf_node = KeyPackage::builder()
        .build(ciphersuite, provider, &signer, credential)
        .expect("An unexpected error occurred.")
        .key_package()
        .leaf_node()
        .clone();
    let sender = LeafNodeIndex::new(1);
    let group_id = GroupId::from_slice(b"group");

    for sender_context in [
        SenderContext::Member((group_id.clone(), sender)),
        SenderContext::ExternalCommit((group_id.clone(), sender)),
    ] {
        let proposal: UpdateOtherProposalIn =
            UpdateOtherProposal::new(sender, leaf_node.clone()).into();
        assert_eq!(
            proposal
                .validate(provider.crypto(), ciphersuite, sender_context)
                .expect_err("An UpdateOther for the sender's own leaf was accepted."),
            ValidationError::UpdateOtherTargetsSender
        );
    }
}
