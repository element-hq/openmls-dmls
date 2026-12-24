use crate::group::{
    errors::ExternalCommitError,
    mls_group::tests_and_kats::utils::{setup_alice_bob_group, setup_client},
    public_group::errors::CreationFromExternalError,
    MlsGroup, MlsGroupJoinConfig,
};

#[openmls_test::openmls_test]
fn test_external_init_broken_signature() {
    let (group_alice, alice_signer, _group_bob, _bob_signer, _alice_credetial_with_key, _bob_credential_with_key) =
        // TODO: don't let alice and bob share the provider
        setup_alice_bob_group(ciphersuite, provider, provider);

    // Now set up charly and try to init externally.
    let (charlie_credential, _charlie_kpb, charlie_signer, _charlie_pk) =
        setup_client("Charlie", ciphersuite, provider);

    let verifiable_group_info = {
        let mut verifiable_group_info = group_alice
            .export_group_info(provider.crypto(), &alice_signer, true)
            .unwrap()
            .into_verifiable_group_info()
            .unwrap();
        verifiable_group_info.break_signature();
        verifiable_group_info
    };

    let result = MlsGroup::join_by_external_commit(
        provider,
        &charlie_signer,
        None,
        verifiable_group_info,
        &MlsGroupJoinConfig::default(),
        None,
        None,
        &[],
        charlie_credential,
    )
    .expect_err("Signature was corrupted. This should have failed.");
    assert!(matches!(
        result,
        ExternalCommitError::PublicGroupError(CreationFromExternalError::InvalidGroupInfoSignature)
    ));
}

/// A member signs a GroupInfo over a context that is not the epoch's (here,
/// other extensions). The joiner cannot tell, but the commit it makes is over
/// that context, so no member takes it.
#[openmls_test::openmls_test]
fn a_join_on_a_group_info_over_another_context_is_refused() {
    use crate::{
        ciphersuite::signable::Signable,
        extensions::{Extension, Extensions, UnknownExtension},
        group::{errors::ValidationError, mls_group::errors::ProcessMessageError},
    };

    let (mut group_alice, _alice_signer, group_bob, bob_signer, _, _) =
        setup_alice_bob_group(ciphersuite, provider, provider);

    for forged in [false, true] {
        let charlie_provider = &Provider::default();
        let (charlie_credential, _kpb, charlie_signer, _pk) =
            setup_client("Charlie", ciphersuite, charlie_provider);

        let mut group_info = group_bob
            .export_group_info(provider.crypto(), &bob_signer, true)
            .unwrap()
            .into_verifiable_group_info()
            .unwrap();
        if forged {
            let mut tbs = group_info.payload_mut().clone();
            tbs.group_context_mut()
                .set_extensions(Extensions::single(Extension::Unknown(
                    0xf5ea,
                    UnknownExtension(b"not the seal".to_vec()),
                )));
            group_info = tbs.sign(&bob_signer).unwrap().into_verifiable_group_info();
        }

        // The joiner takes it: the signature is a member's.
        let (_group_charlie, commit, _) = MlsGroup::join_by_external_commit(
            charlie_provider,
            &charlie_signer,
            None,
            group_info,
            &MlsGroupJoinConfig::default(),
            None,
            None,
            &[],
            charlie_credential,
        )
        .unwrap();

        let taken = group_alice
            .process_message(provider, commit.into_protocol_message().unwrap());
        match taken {
            Ok(_) => assert!(!forged),
            // The commit is signed over the context its maker held.
            Err(e) => assert!(
                forged
                    && matches!(
                        e,
                        ProcessMessageError::ValidationError(ValidationError::InvalidSignature)
                    ),
                "{e:?}"
            ),
        }
    }
}
