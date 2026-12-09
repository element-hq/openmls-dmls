use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::{
    dmls_traits::{DmlsEpoch, DmlsStorageProvider},
    storage::{traits, Entity, Key, StorageProvider},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

#[derive(Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
struct Bytes(Vec<u8>);
impl Key<1> for Bytes {}
impl Entity<1> for Bytes {}
impl traits::GroupId<1> for Bytes {}
impl traits::EpochKey<1> for Bytes {}
impl traits::EncryptionKey<1> for Bytes {}
impl traits::HpkeKeyPair<1> for Bytes {}
impl traits::SignaturePublicKey<1> for Bytes {}
impl traits::SignatureKeyPair<1> for Bytes {}
impl traits::MessageSecretsHead<1> for Bytes {}
impl traits::MessageSecretsHeadRef<1> for Bytes {}
impl traits::PastEpochTree<1> for Bytes {}

type Storage = SqliteStorageProvider<JsonCodec, Connection>;

fn storage() -> Storage {
    let mut storage = Storage::new(Connection::open_in_memory().unwrap());
    storage.initialize().unwrap();
    storage
}

fn bytes(s: &str) -> Bytes {
    Bytes(s.as_bytes().to_vec())
}

/// A public key as the `public_key` column holds it.
fn column(key: &Bytes) -> Vec<u8> {
    JsonCodec::to_vec(key).unwrap()
}

#[test]
fn key_sweep_keeps_only_the_retained() {
    let root = storage();
    let epoch = root.storage_provider_for_epoch(DmlsEpoch(vec![1]));
    let (package_key, leaf_key, old_key) = (bytes("package"), bytes("leaf"), bytes("old"));
    root.write_encryption_key_pair(&package_key, &bytes("p"))
        .unwrap();
    epoch
        .write_encryption_key_pair(&leaf_key, &bytes("l"))
        .unwrap();
    epoch
        .write_encryption_key_pair(&old_key, &bytes("o"))
        .unwrap();

    // Only the key written through the root provider counts as a
    // KeyPackage's.
    let mut retain = root.key_package_owned_encryption_keys().unwrap();
    assert_eq!(retain, vec![column(&package_key)]);

    retain.push(column(&leaf_key));
    epoch.gc_encryption_keys_except(&retain).unwrap();
    let get = |key| root.encryption_key_pair::<Bytes, _>(key).unwrap();
    assert_eq!(get(&package_key), Some(bytes("p")));
    assert_eq!(get(&leaf_key), Some(bytes("l")));
    assert_eq!(get(&old_key), None);

    root.gc_encryption_keys_except(&[]).unwrap();
    assert_eq!(get(&package_key), None);
    assert_eq!(get(&leaf_key), None);
}

#[test]
fn has_any_signature_key_pair() {
    let storage = storage();
    assert!(!storage.has_any_signature_key_pair().unwrap());
    storage
        .write_signature_key_pair(&bytes("public"), &bytes("pair"))
        .unwrap();
    assert!(storage.has_any_signature_key_pair().unwrap());
}

/// The message-secrets head and past epoch trees are read, cloned and
/// deleted per DMLS epoch.
#[test]
fn message_secrets_are_partitioned_by_epoch() {
    let root = storage();
    let (one, two) = (DmlsEpoch(vec![1]), DmlsEpoch(vec![2]));
    let first = root.storage_provider_for_epoch(one);
    let second = root.storage_provider_for_epoch(two.clone());
    let (group, past) = (bytes("group"), bytes("7"));
    let head = |s: &Storage| s.message_secrets_head::<_, Bytes>(&group).unwrap();
    let tree = |s: &Storage| s.past_epoch_tree::<_, _, Bytes>(&group, &past).unwrap();

    first
        .write_message_secrets_head(&group, &bytes("head"))
        .unwrap();
    first
        .write_past_epoch_tree(&group, &past, &bytes("tree"))
        .unwrap();
    assert_eq!(head(&first), Some(bytes("head")));
    assert_eq!(tree(&first), Some(bytes("tree")));
    assert_eq!(head(&second), None);
    assert_eq!(tree(&second), None);

    first.clone_epoch_data(&two).unwrap();
    assert_eq!(head(&second), Some(bytes("head")));
    assert_eq!(tree(&second), Some(bytes("tree")));

    // Overwriting and deleting in one epoch leaves the other alone.
    second
        .write_message_secrets_head(&group, &bytes("head 2"))
        .unwrap();
    second.delete_past_epoch_tree(&group, &past).unwrap();
    assert_eq!(head(&second), Some(bytes("head 2")));
    assert_eq!(tree(&second), None);
    assert_eq!(head(&first), Some(bytes("head")));
    assert_eq!(tree(&first), Some(bytes("tree")));

    first.delete_message_secrets_head(&group).unwrap();
    assert_eq!(head(&first), None);
    second.delete_epoch_data().unwrap();
    assert_eq!(head(&second), None);
    assert_eq!(tree(&first), Some(bytes("tree")));
}
