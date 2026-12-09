//! How DMLS group operations scale with group size: time and bytes for a
//! commit, an add, a removal, a Welcome, a GroupInfo and an external commit,
//! at each size in `DMLS_SCALE` (default `100,1000`).
//!
//! Not a correctness test. Run it in release, it prints a table:
//!
//! ```text
//! DMLS_SCALE=100,1000,10000 cargo test --release -p openmls \
//!     --test dmls_scale -- --ignored --nocapture
//! ```
//!
//! Three members are real (alice commits, bob processes, carol joins by an
//! external commit); the rest are key packages from one throwaway provider,
//! added in batches and never heard from again. That is the worst case for
//! the tree: nobody but alice has ever sent a path, so a first commit
//! encrypts to almost every leaf ("cold"); the second shows the steady
//! state for a committer whose path is filled ("warm").

#![cfg(all(feature = "test-utils", not(target_arch = "wasm32")))]

use std::time::{Duration, Instant};

use openmls::{
    group::{
        dmls::{dmls_group::DmlsGroup, dmls_message::DmlsMessageIn},
        MlsGroupCreateConfig, MlsGroupJoinConfig, StagedWelcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
    },
    prelude::{
        test_utils::new_credential, Ciphersuite, KeyPackage, LeafNodeParameters, MlsMessageBodyIn,
        MlsMessageIn, ProcessedMessageContent,
    },
};
use openmls_libcrux_crypto::CryptoProvider as Crypto;
use openmls_memory_storage::DmlsMemoryStorage;
use openmls_traits::{
    dmls_traits::{DmlsEpoch, DmlsStorageProvider as _, OpenDmlsProvider},
    OpenMlsProvider,
};
use tls_codec::{Deserialize as _, Serialize as _};

/// `DMLS_SUITE=xwing` for X-Wing (ML-KEM-768 with X25519), else X25519, both
/// on the libcrux provider (which the tests' dev-dependencies turn on).
static SUITE: std::sync::LazyLock<Ciphersuite> =
    std::sync::LazyLock::new(|| match std::env::var("DMLS_SUITE").as_deref() {
        Ok("xwing") => Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519,
        _ => Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    });
const BATCH: usize = 500;

fn suite() -> Ciphersuite {
    *SUITE
}

struct MemProvider {
    crypto: Crypto,
    storage: DmlsMemoryStorage,
}

impl OpenMlsProvider for MemProvider {
    type CryptoProvider = Crypto;
    type RandProvider = Crypto;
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
            crypto: crypto(),
            storage: self.storage.storage_provider_for_epoch(epoch),
        }
    }
}

fn crypto() -> Crypto {
    Crypto::new().unwrap()
}

impl Default for MemProvider {
    fn default() -> Self {
        Self {
            crypto: crypto(),
            storage: Default::default(),
        }
    }
}

fn timed<R>(f: impl FnOnce() -> R) -> (R, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

fn as_dmls(epoch: &DmlsEpoch, bytes: &[u8]) -> DmlsMessageIn {
    DmlsMessageIn {
        epoch: epoch.clone(),
        message: MlsMessageIn::tls_deserialize_exact(bytes).unwrap(),
    }
}

/// Process and merge a commit, timed.
fn apply(
    group: &mut DmlsGroup,
    provider: &MemProvider,
    epoch: &DmlsEpoch,
    bytes: &[u8],
) -> Duration {
    timed(|| {
        let processed = group
            .process_message(provider, as_dmls(epoch, bytes))
            .unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("not a commit")
        };
        group.merge_staged_commit(provider, *staged).unwrap();
    })
    .1
}

fn epoch_of(group: &DmlsGroup, provider: &MemProvider) -> DmlsEpoch {
    group.derive_epoch_id(provider.crypto()).unwrap()
}

struct Row(
    &'static str,
    Option<Duration>,
    Option<usize>,
    Option<Duration>,
);

fn measure(n: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    let join_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(suite())
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();

    let alice_p = MemProvider::default();
    let (alice_cred, alice_s) = new_credential(&alice_p, b"alice", suite().signature_algorithm());
    let mut alice = DmlsGroup::new(&alice_p, &alice_s, &create_config, alice_cred).unwrap();

    // The ghosts: n - 2 members nobody is behind.
    let ghosts = MemProvider::default();
    let (packages, made) = timed(|| {
        (0..n.saturating_sub(2))
            .map(|i| {
                let (cred, signer) = new_credential(
                    &ghosts,
                    format!("ghost{i}").as_bytes(),
                    suite().signature_algorithm(),
                );
                KeyPackage::builder()
                    .build(suite(), &ghosts, &signer, cred)
                    .unwrap()
                    .key_package()
                    .clone()
            })
            .collect::<Vec<_>>()
    });
    rows.push(Row(
        "make the ghosts' key packages (all)",
        Some(made),
        None,
        None,
    ));
    let (_, built) = timed(|| {
        for batch in packages.chunks(BATCH) {
            alice.add_members(&alice_p, &alice_s, batch).unwrap();
            alice.merge_pending_commit(&alice_p).unwrap();
        }
    });
    rows.push(Row(
        "add the ghosts, 500 a commit (all)",
        Some(built),
        None,
        None,
    ));

    // Bob is welcomed into the full group.
    let bob_p = MemProvider::default();
    let (bob_cred, bob_s) = new_credential(&bob_p, b"bob", suite().signature_algorithm());
    let bob_kp = KeyPackage::builder()
        .build(suite(), &bob_p, &bob_s, bob_cred)
        .unwrap();
    let kp_len = bob_kp.key_package().tls_serialize_detached().unwrap().len();
    rows.push(Row("one key package", None, Some(kp_len), None));
    let ((commit, welcome, _), took) = timed(|| {
        alice
            .add_members(&alice_p, &alice_s, &[bob_kp.key_package().clone()])
            .unwrap()
    });
    alice.merge_pending_commit(&alice_p).unwrap();
    rows.push(Row(
        "add one member: commit",
        Some(took),
        Some(commit.to_bytes().unwrap().len()),
        None,
    ));
    let welcome_len = welcome.to_bytes().unwrap().len();
    let (mut bob, joined) = timed(|| {
        let staged = StagedWelcome::new_from_welcome(
            &bob_p,
            &join_config,
            welcome.into_welcome().unwrap(),
            None,
        )
        .unwrap();
        DmlsGroup::from_staged_welcome(&bob_p, staged).unwrap()
    });
    rows.push(Row(
        "its Welcome (with the tree); joining from it",
        None,
        Some(welcome_len),
        Some(joined),
    ));
    assert_eq!(bob.members().count(), n);

    // Alice rotates her leaf, twice.
    for label in ["self-update, cold tree", "self-update, own path filled"] {
        let base = epoch_of(&alice, &alice_p);
        let (bundle, took) = timed(|| {
            alice
                .self_update(&alice_p, &alice_s, LeafNodeParameters::default())
                .unwrap()
        });
        let bytes = bundle.dmls_message.to_bytes().unwrap();
        alice.merge_pending_commit(&alice_p).unwrap();
        let processed = apply(&mut bob, &bob_p, &base, &bytes);
        rows.push(Row(label, Some(took), Some(bytes.len()), Some(processed)));
    }

    // An application message.
    let epoch = epoch_of(&alice, &alice_p);
    let (message, took) = timed(|| {
        alice
            .create_message(&alice_p, &alice_s, &[0u8; 512])
            .unwrap()
            .to_bytes()
            .unwrap()
    });
    let (_, read) = timed(|| {
        bob.process_message(&bob_p, as_dmls(&epoch, &message))
            .unwrap()
    });
    rows.push(Row(
        "a 512 byte message",
        Some(took),
        Some(message.len()),
        Some(read),
    ));

    // A GroupInfo, and carol's external commit on it.
    let (info, took) = timed(|| {
        bob.export_group_info(bob_p.crypto(), &bob_s, true)
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    });
    rows.push(Row(
        "GroupInfo (with the tree)",
        Some(took),
        Some(info.len()),
        None,
    ));
    let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(&info)
        .unwrap()
        .extract()
    else {
        panic!("not a group info")
    };
    let carol_p = MemProvider::default();
    let (carol_cred, carol_s) = new_credential(&carol_p, b"carol", suite().signature_algorithm());
    let ((mut carol, commit), took) = timed(|| {
        DmlsGroup::join_by_external_commit(&carol_p, &carol_s, info, &join_config, carol_cred)
            .unwrap()
    });
    let bytes = commit.tls_serialize_detached().unwrap();
    let processed = apply(&mut alice, &alice_p, &epoch, &bytes);
    apply(&mut bob, &bob_p, &epoch, &bytes);
    rows.push(Row(
        "external commit (join by GroupInfo)",
        Some(took),
        Some(bytes.len()),
        Some(processed),
    ));

    // Alice removes a ghost.
    let base = epoch_of(&alice, &alice_p);
    let own = [
        alice.own_leaf_index(),
        bob.own_leaf_index(),
        carol.own_leaf_index(),
    ];
    let ghost = alice
        .members()
        .map(|m| m.index)
        .find(|i| !own.contains(i))
        .unwrap();
    let ((commit, _, _), took) =
        timed(|| alice.remove_members(&alice_p, &alice_s, &[ghost]).unwrap());
    let bytes = commit.to_bytes().unwrap();
    alice.merge_pending_commit(&alice_p).unwrap();
    let processed = apply(&mut bob, &bob_p, &base, &bytes);
    apply(&mut carol, &carol_p, &base, &bytes);
    rows.push(Row(
        "remove one member",
        Some(took),
        Some(bytes.len()),
        Some(processed),
    ));
    assert_eq!(epoch_of(&carol, &carol_p), epoch_of(&alice, &alice_p));
    rows
}

fn ms(d: Option<Duration>) -> String {
    d.map_or("-".into(), |d| format!("{:.1}", d.as_secs_f64() * 1000.0))
}

#[test]
#[ignore = "a measurement, not a check: run in release with --ignored --nocapture"]
fn group_operations_by_size() {
    let sizes = std::env::var("DMLS_SCALE").unwrap_or_else(|_| "100,1000".into());
    for n in sizes
        .split(',')
        .map(|s| s.trim().parse::<usize>().expect("a size"))
    {
        let (rows, took) = timed(|| measure(n));
        println!("\n### {n} members ({:.1}s)\n", took.as_secs_f64());
        println!("| operation | author ms | bytes | receiver ms |");
        println!("|---|---:|---:|---:|");
        for Row(what, author, bytes, receiver) in rows {
            let bytes = bytes.map_or("-".into(), |b| b.to_string());
            println!("| {what} | {} | {bytes} | {} |", ms(author), ms(receiver));
        }
    }
}
