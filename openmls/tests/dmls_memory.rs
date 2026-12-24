//! DMLS over [`openmls_memory_storage::DmlsMemoryStorage`].
//!
//! The first test is the SQLite-backed `dmls::cant_process_same_commit_twice`
//! on the in-memory backend, to show that its epoch partitioning behaves as
//! SQLite's does: `provider_for_epoch`, the `clone_epoch_data` inside
//! `merge_staged_commit`, partitioned reads in `process_message`, and reads
//! of an older epoch through `load_for_epoch`.
//!
//! The provider (`RustCrypto` with `DmlsMemoryStorage`) is built by hand:
//! the `#[opendmls_test]` macro only knows the SQLite one.

#![cfg(all(feature = "test-utils", not(target_arch = "wasm32")))]

use openmls::{
    group::{
        dmls::{
            dmls_group::DmlsGroup, dmls_message::DmlsMessageIn, wrappers::ProcessDmlsMessageError,
        },
        MlsGroupCreateConfig, MlsGroupJoinConfig, ProcessMessageError, StagedWelcome,
    },
    prelude::{
        test_utils::new_credential, Ciphersuite, CredentialWithKey, GroupId, KeyPackage,
        LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessage,
        ProcessedMessageContent, SenderRatchetConfiguration,
    },
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::DmlsMemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{
    dmls_traits::{DmlsEpoch, DmlsStorageProvider as _, OpenDmlsProvider},
    OpenMlsProvider,
};
use tls_codec::{Deserialize as _, Serialize as _};

/// A device's `OpenDmlsProvider`: `RustCrypto` with the in-memory,
/// epoch-partitioned `DmlsMemoryStorage`.
#[derive(Default)]
struct MemProvider {
    crypto: RustCrypto,
    storage: DmlsMemoryStorage,
}

impl OpenMlsProvider for MemProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = DmlsMemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl OpenDmlsProvider for MemProvider {
    fn provider_for_epoch(&self, epoch: DmlsEpoch) -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage: self.storage.storage_provider_for_epoch(epoch),
        }
    }
}

fn create_alice_group(
    ciphersuite: Ciphersuite,
    provider: &impl OpenDmlsProvider,
) -> (DmlsGroup, CredentialWithKey, SignatureKeyPair) {
    let group_config = MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .ciphersuite(ciphersuite)
        .build();

    let (credential_with_key, signature_keys) =
        new_credential(provider, b"Alice", ciphersuite.signature_algorithm());

    let group = DmlsGroup::new(
        provider,
        &signature_keys,
        &group_config,
        credential_with_key.clone(),
    )
    .expect("group creation failed");

    (group, credential_with_key, signature_keys)
}

#[test]
fn memory_backed_dmls_commit_roundtrip() {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

    let alice_provider = MemProvider::default();
    let (mut alice_group, _alice_credential, alice_signer) =
        create_alice_group(ciphersuite, &alice_provider);

    let bob_provider = MemProvider::default();
    let (bob_credential, bob_signer) =
        new_credential(&bob_provider, b"Bob", ciphersuite.signature_algorithm());

    let bob_kpb = KeyPackage::builder()
        .build(ciphersuite, &bob_provider, &bob_signer, bob_credential)
        .unwrap();

    // Alice invites Bob.
    let (_commit, welcome, _group_info) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_kpb.key_package().clone()],
        )
        .unwrap();

    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let epoch_id = alice_group
        .derive_epoch_id(alice_provider.crypto())
        .unwrap();

    // Bob joins from the Welcome: his group state is built in a new epoch
    // partition of his own store.
    let group_config = MlsGroupJoinConfig::builder().build();
    let bob_staged_welcome = StagedWelcome::new_from_welcome(
        &bob_provider,
        &group_config,
        welcome.into_welcome().unwrap(),
        None,
    )
    .unwrap();
    let mut bob_group = DmlsGroup::from_staged_welcome(&bob_provider, bob_staged_welcome).unwrap();

    // Bob self-updates and Alice processes + merges the commit (exercises
    // clone_epoch_data old->temp->new inside merge_staged_commit).
    let first_commit_result = bob_group
        .self_update(&bob_provider, &bob_signer, LeafNodeParameters::default())
        .unwrap();
    let dmls_message_bytes = first_commit_result
        .dmls_message
        .tls_serialize_detached()
        .unwrap();
    let dmls_message = DmlsMessageIn::tls_deserialize_exact(dmls_message_bytes.as_slice()).unwrap();

    let processed_message = alice_group
        .process_message(&alice_provider, dmls_message.clone())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("Expected a staged commit message");
    };
    alice_group
        .merge_staged_commit(&alice_provider, *staged_commit)
        .unwrap();

    // Load the group state of the epoch before the commit: a read of one
    // older epoch's partition.
    let mut alice_old_group = DmlsGroup::load_for_epoch(
        alice_provider.storage(),
        epoch_id.clone(),
        alice_group.group_id(),
    )
    .unwrap();

    // Processing the same commit again must fail (its init secret input is
    // punctured), which shows the older epoch's state was read back from its
    // partition as it was left.
    let err = alice_old_group
        .process_message(&alice_provider, dmls_message)
        .unwrap_err();
    assert!(matches!(
        err,
        ProcessDmlsMessageError::ProcessMessageError(ProcessMessageError::InvalidCommit(
            openmls::group::StageCommitError::LibraryError(_)
        ))
    ));

    // A fresh commit on the old epoch still processes + merges cleanly.
    bob_group.clear_pending_commit(&bob_provider).unwrap();
    let second_commit_result = bob_group
        .self_update(&bob_provider, &bob_signer, LeafNodeParameters::default())
        .unwrap();
    let dmls_message_bytes = second_commit_result
        .dmls_message
        .tls_serialize_detached()
        .unwrap();
    let dmls_message = DmlsMessageIn::tls_deserialize_exact(dmls_message_bytes.as_slice()).unwrap();

    let processed_message = alice_old_group
        .process_message(&alice_provider, dmls_message)
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("Expected a staged commit message");
    };
    alice_old_group
        .merge_staged_commit(&alice_provider, *staged_commit)
        .unwrap();
}

/// A member that a commit removes merges it without a panic (it has no new
/// epoch to move to), and its group then refuses to be used.
#[test]
fn a_removed_member_merges_the_commit_that_removes_it() {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let alice_provider = MemProvider::default();
    let (mut alice_group, _, alice_signer) = create_alice_group(ciphersuite, &alice_provider);
    let bob_provider = MemProvider::default();
    let (bob_credential, bob_signer) =
        new_credential(&bob_provider, b"Bob", ciphersuite.signature_algorithm());
    let bob_kpb = KeyPackage::builder()
        .build(ciphersuite, &bob_provider, &bob_signer, bob_credential)
        .unwrap();
    let (_, welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_kpb.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let bob_staged_welcome = StagedWelcome::new_from_welcome(
        &bob_provider,
        &MlsGroupJoinConfig::builder().build(),
        welcome.into_welcome().unwrap(),
        None,
    )
    .unwrap();
    let mut bob_group = DmlsGroup::from_staged_welcome(&bob_provider, bob_staged_welcome).unwrap();

    let (removal, ..) = alice_group
        .remove_members(
            &alice_provider,
            &alice_signer,
            &[bob_group.own_leaf_index()],
        )
        .unwrap();
    let removal =
        DmlsMessageIn::tls_deserialize_exact(removal.tls_serialize_detached().unwrap().as_slice())
            .unwrap();
    assert_eq!(removal.group_id(), Some(alice_group.group_id()));

    let processed = bob_group.process_message(&bob_provider, removal).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) = processed.into_content()
    else {
        panic!("Expected a staged commit message");
    };
    bob_group
        .merge_staged_commit(&bob_provider, *staged_commit)
        .unwrap();

    assert!(!bob_group.is_active());
    assert!(bob_group.derive_epoch_id(bob_provider.crypto()).is_err());
    bob_group.clear_pending_commit(&bob_provider).unwrap();
    bob_group
        .self_update(&bob_provider, &bob_signer, LeafNodeParameters::default())
        .unwrap_err();
    bob_group
        .create_message(&bob_provider, &bob_signer, b"hello")
        .unwrap_err();
}

#[test]
fn a_group_is_created_with_the_group_id_given() {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let provider = MemProvider::default();
    let (credential, signer) =
        new_credential(&provider, b"Alice", ciphersuite.signature_algorithm());
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();
    let group_id = GroupId::from_slice(b"chosen by the application");
    let group =
        DmlsGroup::new_with_group_id(&provider, &signer, &config, credential, group_id.clone())
            .unwrap();
    assert_eq!(group.group_id(), &group_id);

    // It is stored under the epoch it is in, like any other.
    let epoch = group.derive_epoch_id(provider.crypto()).unwrap();
    assert!(DmlsGroup::load_for_epoch(provider.storage(), epoch, &group_id).is_some());
}

/// The HPKE key sweep keeps the keys it is told to and deletes the rest.
#[test]
fn the_key_sweep_keeps_only_the_retained() {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let alice_provider = MemProvider::default();
    let (mut alice_group, _, alice_signer) = create_alice_group(ciphersuite, &alice_provider);
    let bob_provider = MemProvider::default();
    let (bob_credential, bob_signer) =
        new_credential(&bob_provider, b"Bob", ciphersuite.signature_algorithm());
    let bob_kpb = KeyPackage::builder()
        .build(ciphersuite, &bob_provider, &bob_signer, bob_credential)
        .unwrap();
    alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_kpb.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();

    // Alice's index holds her genesis leaf key and her add's path (a leaf
    // and a parent); the partition keeps the path, so a sweep retaining only
    // the current leaf's key drops the other two.
    let storage = alice_provider.storage();
    assert_eq!(storage.encryption_key_pair_count(), 3);
    let own = alice_group.own_leaf_index();
    let current = alice_group
        .members()
        .find(|m| m.index == own)
        .unwrap()
        .encryption_key;
    storage.gc_encryption_keys_except(&[current]).unwrap();
    assert_eq!(storage.encryption_key_pair_count(), 1);
    storage.gc_encryption_keys_except(&[]).unwrap();
    assert_eq!(storage.encryption_key_pair_count(), 0);
}

/// Alice and Bob in a group of two.
struct Pair {
    alice_provider: MemProvider,
    alice_group: DmlsGroup,
    alice_signer: SignatureKeyPair,
    bob_provider: MemProvider,
    bob_group: DmlsGroup,
    bob_signer: SignatureKeyPair,
    /// The epoch both are in.
    epoch: DmlsEpoch,
}

impl Pair {
    /// Alice creates the group and adds Bob, who joins with `bob_config`.
    fn new(bob_config: &MlsGroupJoinConfig) -> Self {
        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        let alice_provider = MemProvider::default();
        let (mut alice_group, _, alice_signer) = create_alice_group(ciphersuite, &alice_provider);
        let bob_provider = MemProvider::default();
        let (bob_credential, bob_signer) =
            new_credential(&bob_provider, b"Bob", ciphersuite.signature_algorithm());
        let bob_kpb = KeyPackage::builder()
            .build(ciphersuite, &bob_provider, &bob_signer, bob_credential)
            .unwrap();
        let (_, welcome, _) = alice_group
            .add_members(
                &alice_provider,
                &alice_signer,
                &[bob_kpb.key_package().clone()],
            )
            .unwrap();
        alice_group.merge_pending_commit(&alice_provider).unwrap();
        let epoch = alice_group
            .derive_epoch_id(alice_provider.crypto())
            .unwrap();
        let staged = StagedWelcome::new_from_welcome(
            &bob_provider,
            bob_config,
            welcome.into_welcome().unwrap(),
            None,
        )
        .unwrap();
        let bob_group = DmlsGroup::from_staged_welcome(&bob_provider, staged).unwrap();
        Self {
            alice_provider,
            alice_group,
            alice_signer,
            bob_provider,
            bob_group,
            bob_signer,
            epoch,
        }
    }

    /// An application message of this epoch, as it arrives.
    fn framed(&self, message: MlsMessageOut) -> DmlsMessageIn {
        let bytes = message.tls_serialize_detached().unwrap();
        DmlsMessageIn {
            epoch: self.epoch.clone(),
            message: MlsMessageIn::tls_deserialize_exact(&bytes).unwrap(),
        }
    }
}

/// The plaintext of an application message, or the error processing it.
fn read<E: std::fmt::Debug>(
    processed: Result<ProcessedMessage, ProcessDmlsMessageError<E>>,
) -> Result<Vec<u8>, ProcessDmlsMessageError<E>> {
    match processed?.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => Ok(message.into_bytes()),
        _ => panic!("not an application message"),
    }
}

/// Compaction persists: a group reloaded from its partition after
/// `compact_message_secrets` has no secret tree node left to derive from,
/// and still decrypts a message sent on the epoch.
#[test]
fn compaction_persists() {
    let mut pair = Pair::new(&MlsGroupJoinConfig::default());
    let alice_at_epoch = pair.alice_provider.provider_for_epoch(pair.epoch.clone());
    assert!(!pair.alice_group.secret_tree_is_compacted());
    pair.alice_group
        .compact_message_secrets(&alice_at_epoch)
        .unwrap();

    let mut reloaded = DmlsGroup::load_for_epoch(
        pair.alice_provider.storage(),
        pair.epoch.clone(),
        pair.alice_group.group_id(),
    )
    .unwrap();
    assert!(reloaded.secret_tree_is_compacted());
    let message = pair
        .bob_group
        .create_message(&pair.bob_provider, &pair.bob_signer, b"hi")
        .unwrap();
    let message = pair.framed(message);
    assert_eq!(
        read(reloaded.process_message(&alice_at_epoch, message)).unwrap(),
        b"hi"
    );
}

/// A used decryption secret is deleted by default, and kept to be used again
/// if the sender ratchet configuration has a TTL for past secrets.
#[test]
fn a_used_secret_is_kept_only_with_a_ttl() {
    let hour = 60 * 60 * 1000;
    let with_ttl = MlsGroupJoinConfig::builder()
        .sender_ratchet_configuration(
            SenderRatchetConfiguration::default().with_past_secret_ttl_ms(hour),
        )
        .build();
    for (bob_config, kept) in [(MlsGroupJoinConfig::default(), false), (with_ttl, true)] {
        let mut pair = Pair::new(&bob_config);
        let message = pair
            .alice_group
            .create_message(&pair.alice_provider, &pair.alice_signer, b"hi")
            .unwrap();
        let message = pair.framed(message);
        let mut bob_reads = || {
            read(
                pair.bob_group
                    .process_message(&pair.bob_provider, message.clone()),
            )
        };
        assert_eq!(bob_reads().unwrap(), b"hi");
        assert_eq!(bob_reads().is_ok(), kept);

        // A sweep within the TTL deletes nothing, and persists.
        let bob_at_epoch = pair.bob_provider.provider_for_epoch(pair.epoch.clone());
        pair.bob_group.prune_message_secrets(&bob_at_epoch).unwrap();
        let mut reloaded = DmlsGroup::load_for_epoch(
            pair.bob_provider.storage(),
            pair.epoch.clone(),
            pair.bob_group.group_id(),
        )
        .unwrap();
        let again = read(reloaded.process_message(&pair.bob_provider, message.clone()));
        assert_eq!(again.is_ok(), kept);
    }
}

/// A device joins by an external commit on a GroupInfo a member exported,
/// while a member commits on the same epoch: the members apply both (the
/// external commit must leave the base epoch's own init secret alone, or
/// the sibling commit would not verify), everyone on the joiner's branch
/// reads each other, and the joiner can resync (join again, replacing its
/// old leaf).
#[test]
fn memory_backed_dmls_external_join() {
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let alice_provider = MemProvider::default();
    let (mut alice_group, _, alice_signer) = create_alice_group(ciphersuite, &alice_provider);

    let bob_provider = MemProvider::default();
    let (bob_credential, bob_signer) =
        new_credential(&bob_provider, b"Bob", ciphersuite.signature_algorithm());
    let bob_kpb = KeyPackage::builder()
        .build(ciphersuite, &bob_provider, &bob_signer, bob_credential)
        .unwrap();
    let (_commit, welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_kpb.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let join_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let staged = StagedWelcome::new_from_welcome(
        &bob_provider,
        &join_config,
        welcome.into_welcome().unwrap(),
        None,
    )
    .unwrap();
    let mut bob_group = DmlsGroup::from_staged_welcome(&bob_provider, staged).unwrap();
    let base = alice_group
        .derive_epoch_id(alice_provider.crypto())
        .unwrap();

    let group_info_of = |group: &DmlsGroup, provider: &MemProvider, signer: &SignatureKeyPair| {
        let bytes = group
            .export_group_info(provider.crypto(), signer, true)
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        match MlsMessageIn::tls_deserialize_exact(&bytes)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::GroupInfo(info) => info,
            _ => panic!("not a group info"),
        }
    };
    let as_dmls = |epoch: &DmlsEpoch, bytes: &[u8]| DmlsMessageIn {
        epoch: epoch.clone(),
        message: MlsMessageIn::tls_deserialize_exact(bytes).unwrap(),
    };
    let apply = |group: &mut DmlsGroup, provider: &MemProvider, message: DmlsMessageIn| {
        let processed = group.process_message(provider, message).unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("not a commit")
        };
        // The staged commit tells what the epoch it starts will have for an
        // epoch id and an exporter.
        let crypto = provider.crypto();
        let epoch = staged.derive_epoch_id(crypto).unwrap().unwrap();
        let exported = staged.export_secret(crypto, "label", b"context", 32);
        group.merge_staged_commit(provider, *staged).unwrap();
        assert_eq!(group.derive_epoch_id(crypto).unwrap(), epoch);
        assert_eq!(
            group
                .export_secret(crypto, "label", b"context", 32)
                .unwrap(),
            exported.unwrap().unwrap()
        );
    };

    // Carol joins by herself, on Bob's GroupInfo.
    let carol_provider = MemProvider::default();
    let (carol_credential, carol_signer) =
        new_credential(&carol_provider, b"Carol", ciphersuite.signature_algorithm());
    let (mut carol_group, commit) = DmlsGroup::join_by_external_commit(
        &carol_provider,
        &carol_signer,
        group_info_of(&bob_group, &bob_provider, &bob_signer),
        &join_config,
        carol_credential.clone(),
    )
    .unwrap();
    let external = commit.tls_serialize_detached().unwrap();
    let joined = carol_group
        .derive_epoch_id(carol_provider.crypto())
        .unwrap();
    assert!(DmlsGroup::load_for_epoch(
        carol_provider.storage(),
        joined.clone(),
        carol_group.group_id()
    )
    .is_some());

    // Alice commits on the same epoch at the same time.
    let update = alice_group
        .self_update(
            &alice_provider,
            &alice_signer,
            LeafNodeParameters::default(),
        )
        .unwrap()
        .dmls_message
        .to_bytes()
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let sibling = alice_group
        .derive_epoch_id(alice_provider.crypto())
        .unwrap();

    // Bob applies the external commit, then Alice's on the retained base.
    apply(&mut bob_group, &bob_provider, as_dmls(&base, &external));
    assert_eq!(
        bob_group.derive_epoch_id(bob_provider.crypto()).unwrap(),
        joined
    );
    let mut bob_at_base =
        DmlsGroup::load_for_epoch(bob_provider.storage(), base.clone(), bob_group.group_id())
            .unwrap();
    apply(&mut bob_at_base, &bob_provider, as_dmls(&base, &update));
    assert_eq!(
        bob_at_base.derive_epoch_id(bob_provider.crypto()).unwrap(),
        sibling
    );

    // Alice applies the external commit on the retained base, after her own.
    let mut alice_at_base = DmlsGroup::load_for_epoch(
        alice_provider.storage(),
        base.clone(),
        alice_group.group_id(),
    )
    .unwrap();
    apply(
        &mut alice_at_base,
        &alice_provider,
        as_dmls(&base, &external),
    );
    assert_eq!(
        alice_at_base
            .derive_epoch_id(alice_provider.crypto())
            .unwrap(),
        joined
    );
    assert_eq!(alice_at_base.members().count(), 3);

    // Carol's branch reads Carol, and Carol reads Bob.
    let hello = carol_group
        .create_message(&carol_provider, &carol_signer, b"hello")
        .unwrap();
    let hello = hello.tls_serialize_detached().unwrap();
    for (group, provider) in [
        (&mut bob_group, &bob_provider),
        (&mut alice_at_base, &alice_provider),
    ] {
        let processed = group
            .process_message(provider, as_dmls(&joined, &hello))
            .unwrap();
        let ProcessedMessageContent::ApplicationMessage(message) = processed.into_content() else {
            panic!("not an application message")
        };
        assert_eq!(message.into_bytes(), b"hello");
    }
    let reply = bob_group
        .create_message(&bob_provider, &bob_signer, b"hi")
        .unwrap();
    let reply = reply.tls_serialize_detached().unwrap();
    let processed = carol_group
        .process_message(&carol_provider, as_dmls(&joined, &reply))
        .unwrap();
    assert!(matches!(
        processed.into_content(),
        ProcessedMessageContent::ApplicationMessage(_)
    ));

    // Carol resyncs: a second external commit, replacing her leaf.
    let (resynced, commit) = DmlsGroup::join_by_external_commit(
        &carol_provider,
        &carol_signer,
        group_info_of(&bob_group, &bob_provider, &bob_signer),
        &join_config,
        carol_credential,
    )
    .unwrap();
    apply(
        &mut bob_group,
        &bob_provider,
        as_dmls(&joined, &commit.tls_serialize_detached().unwrap()),
    );
    assert_eq!(bob_group.members().count(), 3);
    assert_eq!(
        bob_group.derive_epoch_id(bob_provider.crypto()).unwrap(),
        resynced.derive_epoch_id(carol_provider.crypto()).unwrap()
    );

    // Carol takes her place over under a new signature key: the commit
    // removes the leaf that has the old one.
    let old_key = carol_signer.to_public_vec();
    let (new_credential, new_signer) =
        new_credential(&carol_provider, b"Carol", ciphersuite.signature_algorithm());
    let at = bob_group.derive_epoch_id(bob_provider.crypto()).unwrap();
    let (replaced, commit) = DmlsGroup::join_by_external_commit_replacing(
        &carol_provider,
        &new_signer,
        group_info_of(&bob_group, &bob_provider, &bob_signer),
        &join_config,
        new_credential,
        &|member| member.signature_key == old_key,
    )
    .unwrap();
    apply(
        &mut bob_group,
        &bob_provider,
        as_dmls(&at, &commit.tls_serialize_detached().unwrap()),
    );
    assert_eq!(bob_group.members().count(), 3);
    assert!(bob_group.members().all(|m| m.signature_key != old_key));
    assert_eq!(
        bob_group.derive_epoch_id(bob_provider.crypto()).unwrap(),
        replaced.derive_epoch_id(carol_provider.crypto()).unwrap()
    );
}
