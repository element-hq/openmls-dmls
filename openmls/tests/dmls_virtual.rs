//! Several devices sharing one leaf (a "virtual client").
//!
//! Alice has several devices (a1, a2, ...) on one leaf; Bob is an ordinary
//! member. A sibling takes over a copy of a group's state, reads what its
//! siblings send, sends without drawing the keys they draw, and follows a
//! commit a sibling made from their shared leaf.
//!
//! ```text
//! cargo test -p openmls --test dmls_virtual
//! cargo test --release -p openmls --test dmls_virtual -- --ignored --nocapture
//! ```

#![cfg(all(feature = "test-utils", not(target_arch = "wasm32")))]

use openmls::{
    group::{
        dmls::{dmls_group::DmlsGroup, dmls_message::DmlsMessageIn},
        MlsGroupCreateConfig, MlsGroupJoinConfig, StagedWelcome,
    },
    prelude::{
        test_utils::new_credential, Ciphersuite, KeyPackage, LeafNodeParameters, MlsMessageIn,
        NewSignerBundle, ProcessedMessageContent,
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

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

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

/// A message on the wire: an application message with the epoch it names,
/// or a commit as DMLS frames it.
enum Wire {
    Message(DmlsEpoch, Vec<u8>),
    Commit(Vec<u8>),
}

impl Wire {
    fn parse(&self) -> DmlsMessageIn {
        match self {
            Wire::Message(epoch, bytes) => DmlsMessageIn {
                epoch: epoch.clone(),
                message: MlsMessageIn::tls_deserialize_exact(bytes).unwrap(),
            },
            Wire::Commit(bytes) => DmlsMessageIn::tls_deserialize_exact(bytes).unwrap(),
        }
    }
}

struct Device {
    provider: MemProvider,
    group: DmlsGroup,
    signer: SignatureKeyPair,
}

impl Device {
    fn epoch(&self) -> DmlsEpoch {
        self.group.derive_epoch_id(self.provider.crypto()).unwrap()
    }

    fn send(&mut self, text: &str) -> Wire {
        let message = self
            .group
            .create_message(&self.provider, &self.signer, text.as_bytes())
            .unwrap();
        Wire::Message(self.epoch(), message.tls_serialize_detached().unwrap())
    }

    fn incoming(&mut self, wire: &Wire) -> ProcessedMessageContent {
        self.group
            .process_message(&self.provider, wire.parse())
            .unwrap()
            .into_content()
    }

    fn read(&mut self, wire: &Wire) -> String {
        let ProcessedMessageContent::ApplicationMessage(message) = self.incoming(wire) else {
            panic!("not an application message")
        };
        String::from_utf8(message.into_bytes()).unwrap()
    }

    fn cannot_read(&mut self, wire: &Wire) {
        assert!(self
            .group
            .process_message(&self.provider, wire.parse())
            .is_err());
    }

    /// Commit a path update; returns the commit and, for siblings, the new
    /// leaf key.
    fn update(&mut self) -> (Wire, Vec<u8>) {
        let bundle = self
            .group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .unwrap();
        let commit = bundle.dmls_message.tls_serialize_detached().unwrap();
        self.group.merge_pending_commit(&self.provider).unwrap();
        let key = self.group.export_leaf_key(&self.provider).unwrap();
        (Wire::Commit(commit), key)
    }

    fn follow(&mut self, commit: &Wire) {
        let ProcessedMessageContent::StagedCommitMessage(staged) = self.incoming(commit) else {
            panic!("not a commit")
        };
        self.group
            .merge_staged_commit(&self.provider, *staged)
            .unwrap();
    }

    /// A second device on this one's leaf, from a copy of its state.
    fn sibling(&self, slot: u8) -> (Device, usize) {
        let state = self.provider.storage.export_bytes().unwrap();
        let provider = MemProvider {
            crypto: RustCrypto::default(),
            storage: DmlsMemoryStorage::import_bytes(&state).unwrap(),
        };
        let mut group =
            DmlsGroup::load_for_epoch(provider.storage(), self.epoch(), self.group.group_id())
                .unwrap();
        group.set_sibling_slot(&provider, slot).unwrap();
        let signer = SignatureKeyPair::tls_deserialize_exact(
            self.signer.tls_serialize_detached().unwrap().as_slice(),
        )
        .unwrap();
        (
            Device {
                provider,
                group,
                signer,
            },
            state.len(),
        )
    }
}

/// Alice's first device in a group of `members` (the others are key
/// packages nobody holds), and Bob if asked for.
fn room(members: usize, with_bob: bool) -> (Device, Option<Device>) {
    let provider = MemProvider::default();
    let (credential, signer) = new_credential(&provider, b"Alice", SUITE.signature_algorithm());
    let config = MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .ciphersuite(SUITE)
        .build();
    let group = DmlsGroup::new(&provider, &signer, &config, credential).unwrap();
    let mut a1 = Device {
        provider,
        group,
        signer,
    };
    a1.group.set_sibling_slot(&a1.provider, 0).unwrap();

    let bob_provider = MemProvider::default();
    let (bob_credential, bob_signer) =
        new_credential(&bob_provider, b"Bob", SUITE.signature_algorithm());
    let mut packages = vec![KeyPackage::builder()
        .build(SUITE, &bob_provider, &bob_signer, bob_credential)
        .unwrap()
        .key_package()
        .clone()];
    let other = MemProvider::default();
    for n in 2..members {
        let (credential, signer) = new_credential(
            &other,
            format!("m{n}").as_bytes(),
            SUITE.signature_algorithm(),
        );
        packages.push(
            KeyPackage::builder()
                .build(SUITE, &other, &signer, credential)
                .unwrap()
                .key_package()
                .clone(),
        );
    }
    let (_, welcome, _) = a1
        .group
        .add_members(&a1.provider, &a1.signer, &packages)
        .unwrap();
    a1.group.merge_pending_commit(&a1.provider).unwrap();

    let bob = with_bob.then(|| {
        let staged = StagedWelcome::new_from_welcome(
            &bob_provider,
            &MlsGroupJoinConfig::builder().build(),
            welcome.into_welcome().unwrap(),
            None,
        )
        .unwrap();
        let group = DmlsGroup::from_staged_welcome(&bob_provider, staged).unwrap();
        Device {
            provider: bob_provider,
            group,
            signer: bob_signer,
        }
    });
    (a1, bob)
}

#[test]
fn siblings_read_each_other_and_never_share_a_key() {
    let (mut a1, bob) = room(2, true);
    let mut bob = bob.unwrap();
    let (mut a2, _) = a1.sibling(1);
    let (mut a3, _) = a1.sibling(openmls::group::dmls::LISTEN);

    // Both send first messages from the same leaf in the same epoch.
    let from_a1 = a1.send("from a1");
    let from_a2 = a2.send("from a2");
    assert_eq!(bob.read(&from_a1), "from a1");
    assert_eq!(bob.read(&from_a2), "from a2");
    assert_eq!(a2.read(&from_a1), "from a1");
    assert_eq!(a1.read(&from_a2), "from a2");

    // A device still cannot read its own message back.
    a1.cannot_read(&from_a1);
    a2.cannot_read(&from_a2);

    // A device with no slot yet reads both and cannot send.
    assert_eq!(a3.read(&from_a1), "from a1");
    assert_eq!(a3.read(&from_a2), "from a2");
    assert!(a3
        .group
        .create_message(&a3.provider, &a3.signer, b"no")
        .is_err());

    // Interleaved, out of order, and from Bob to both.
    let second = a2.send("a2 again");
    let third = a1.send("a1 again");
    let fourth = a2.send("a2 thrice");
    assert_eq!(a1.read(&fourth), "a2 thrice");
    assert_eq!(a1.read(&second), "a2 again");
    assert_eq!(bob.read(&third), "a1 again");
    assert_eq!(a2.read(&third), "a1 again");
    // A device that takes over a sibling's state after it has sent reads
    // what that sibling sends next.
    let (mut a4, _) = a2.sibling(2);
    let fifth = a2.send("a2 to a late sibling");
    assert_eq!(a4.read(&fifth), "a2 to a late sibling");
    assert_eq!(a1.read(&fifth), "a2 to a late sibling");
    let sixth = a4.send("a4 speaks");
    assert_eq!(a2.read(&sixth), "a4 speaks");
    assert_eq!(bob.read(&sixth), "a4 speaks");

    let from_bob = bob.send("from bob");
    assert_eq!(a1.read(&from_bob), "from bob");
    assert_eq!(a2.read(&from_bob), "from bob");
}

#[test]
fn a_sibling_follows_a_commit_from_the_shared_leaf() {
    let (mut a1, bob) = room(2, true);
    let mut bob = bob.unwrap();
    let (mut a2, _) = a1.sibling(1);
    let (mut a3, _) = a1.sibling(2);

    // a1 commits. A sibling without the new leaf key takes the commit for
    // its own and refuses it.
    let (commit, key) = a1.update();
    a3.cannot_read(&commit);
    DmlsGroup::import_leaf_key(&a2.provider, &key).unwrap();
    a2.follow(&commit);
    bob.follow(&commit);
    assert_eq!(a2.epoch(), a1.epoch());
    assert_eq!(bob.epoch(), a1.epoch());

    // Everyone talks in the new epoch.
    let from_a2 = a2.send("a2 after a1's commit");
    assert_eq!(a1.read(&from_a2), "a2 after a1's commit");
    assert_eq!(bob.read(&from_a2), "a2 after a1's commit");

    // The other way round, then a commit by Bob that both follow as
    // ordinary receivers (so both hold the shared leaf's path keys).
    let (commit, key) = a2.update();
    DmlsGroup::import_leaf_key(&a1.provider, &key).unwrap();
    a1.follow(&commit);
    bob.follow(&commit);
    let (commit, _) = bob.update();
    a1.follow(&commit);
    a2.follow(&commit);
    assert_eq!(a1.epoch(), bob.epoch());
    assert_eq!(a2.epoch(), bob.epoch());

    let from_bob = bob.send("bob at the end");
    assert_eq!(a1.read(&from_bob), "bob at the end");
    assert_eq!(a2.read(&from_bob), "bob at the end");
    let from_a1 = a1.send("a1 at the end");
    assert_eq!(a2.read(&from_a1), "a1 at the end");
    assert_eq!(bob.read(&from_a1), "a1 at the end");
}

/// How much a device hands a sibling for one room.
#[test]
#[ignore = "sizes, run by hand"]
fn the_state_a_sibling_takes_over() {
    println!("| members | state handed over (the store's JSON) | largest rows |");
    for members in [10, 100, 1000] {
        let (a1, _) = room(members, false);
        // Only the current epoch goes to a sibling.
        let current = a1.epoch();
        let mut rows: Vec<(String, usize)> = a1
            .provider
            .storage
            .compute_dirty()
            .rows
            .iter()
            .filter(|(partition, ..)| partition.len() <= 1 || partition[1..] == current.0[..])
            .map(|(_, key, value)| {
                let label: String = key
                    .iter()
                    .take_while(|b| b.is_ascii_alphabetic())
                    .map(|b| *b as char)
                    .collect();
                (label, key.len() + value.as_ref().map_or(0, Vec::len))
            })
            .collect();
        rows.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
        let bytes: usize = rows.iter().map(|(_, size)| size).sum();
        let top: Vec<_> = rows
            .iter()
            .take(3)
            .map(|(l, s)| format!("{l} {:.1}KB", *s as f64 / 1024.0))
            .collect();
        println!(
            "| {members} | {:.1}KB | {} |",
            bytes as f64 / 1024.0,
            top.join(", ")
        );
    }
}

/// A commit moves its author's leaf to a new credential and signature key:
/// signed with the old key, it is followed by the others, who then verify
/// what the leaf sends against the new one.
#[test]
fn a_commit_moves_the_leaf_to_a_new_signature_key() {
    let (mut a1, bob) = room(2, true);
    let mut bob = bob.unwrap();
    let (credential_with_key, signer) =
        new_credential(&a1.provider, b"Alice", SUITE.signature_algorithm());
    let new_key = signer.to_public_vec();

    let bundle = a1
        .group
        .commit_changing_signer(
            &a1.provider,
            &a1.signer,
            vec![],
            vec![],
            vec![],
            LeafNodeParameters::default(),
            Some(NewSignerBundle {
                signer: &signer,
                credential_with_key,
            }),
        )
        .unwrap();
    let commit = Wire::Commit(bundle.dmls_message.tls_serialize_detached().unwrap());
    a1.group.merge_pending_commit(&a1.provider).unwrap();
    a1.signer = signer;
    bob.follow(&commit);

    let leaf = a1.group.own_leaf_index();
    for device in [&a1, &bob] {
        let member = device.group.members().find(|m| m.index == leaf).unwrap();
        assert_eq!(member.signature_key, new_key);
    }
    let after = a1.send("under the new key");
    assert_eq!(bob.read(&after), "under the new key");
}
