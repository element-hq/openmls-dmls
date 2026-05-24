use std::marker::PhantomData;

use openmls_traits::storage::{Entity, Key};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    codec::Codec,
    wrappers::{EntityRefWrapper, EntityWrapper, KeyRefWrapper},
    STORAGE_PROVIDER_VERSION,
};

pub(crate) struct StorableEncryptionKeyPair<EncryptionKeyPair: Entity<STORAGE_PROVIDER_VERSION>>(
    pub EncryptionKeyPair,
);

impl<EncryptionKeyPair: Entity<STORAGE_PROVIDER_VERSION>>
    StorableEncryptionKeyPair<EncryptionKeyPair>
{
    fn from_row<C: Codec>(row: &rusqlite::Row) -> Result<Self, rusqlite::Error> {
        let EntityWrapper::<C, _>(encryption_key_pair, ..) = row.get(0)?;
        Ok(Self(encryption_key_pair))
    }

    pub(super) fn load<C: Codec, EncryptionKey: Key<STORAGE_PROVIDER_VERSION>>(
        connection: &Connection,
        public_key: &EncryptionKey,
        _epoch_id: &[u8],
    ) -> Result<Option<EncryptionKeyPair>, rusqlite::Error> {
        // Intentionally slice-AGNOSTIC: the `public_key` column is already a
        // PRIMARY KEY on this table, so each HPKE public key exists at most
        // once globally — tagging it with a `dmls_epoch_id` was just metadata
        // about which slice originally wrote it. Filtering lookup by
        // dmls_epoch_id meant DMLS fork-merge couldn't find a peer's *own*
        // private key when their leaf was imported into a sibling extremity
        // via UpdateOtherProposal (the key lived in their original
        // extremity's slice, not the slice the merger commit was being
        // processed against).
        //
        // The `_epoch_id` parameter is retained for ABI compatibility with
        // other StorageProvider callers but unused. `delete_encryption_key_pairs`
        // (the slice-scoped cleanup hook) is still slice-filtered — see
        // `dmls.rs:61`.
        let _ = _epoch_id;
        connection
            .query_row(
                "SELECT key_pair
                FROM openmls_encryption_keys
                WHERE public_key = ?1
                    AND provider_version = ?2",
                params![
                    KeyRefWrapper::<C, _>(public_key, PhantomData),
                    STORAGE_PROVIDER_VERSION,
                ],
                Self::from_row::<C>,
            )
            .map(|x| x.0)
            .optional()
    }
}

pub(crate) struct StorableEncryptionKeyPairRef<
    'a,
    EncryptionKeyPair: Entity<STORAGE_PROVIDER_VERSION>,
>(pub &'a EncryptionKeyPair);

impl<EncryptionKeyPair: Entity<STORAGE_PROVIDER_VERSION>>
    StorableEncryptionKeyPairRef<'_, EncryptionKeyPair>
{
    pub(super) fn store<C: Codec, EncryptionKey: Key<STORAGE_PROVIDER_VERSION>>(
        &self,
        connection: &Connection,
        public_key: &EncryptionKey,
        epoch_id: &[u8],
    ) -> Result<(), rusqlite::Error> {
        // `OR IGNORE`: the table's PRIMARY KEY is `public_key`; the same
        // pub key can show up multiple times in this codepath (clone
        // operations, the DMLS-port `store_epoch_keypairs` mirror, etc.)
        // and we don't want to fail on duplicates — the keypair material
        // is the same in every write because the public key uniquely
        // determines the private key.
        connection.execute(
            "INSERT OR IGNORE INTO openmls_encryption_keys (public_key, key_pair, provider_version, dmls_epoch_id)
            VALUES (?1, ?2, ?3, ?4)",
            params![
                KeyRefWrapper::<C, _>(public_key, PhantomData),
                EntityRefWrapper::<C, _>(self.0, PhantomData),
                STORAGE_PROVIDER_VERSION,
                epoch_id
            ],
        )?;
        Ok(())
    }
}

pub(crate) struct StorableEncryptionPublicKeyRef<
    'a,
    EncryptionPublicKey: Key<STORAGE_PROVIDER_VERSION>,
>(pub &'a EncryptionPublicKey);

impl<EncryptionPublicKey: Key<STORAGE_PROVIDER_VERSION>>
    StorableEncryptionPublicKeyRef<'_, EncryptionPublicKey>
{
    pub(super) fn delete<C: Codec>(
        &self,
        connection: &Connection,
        epoch_id: &[u8],
    ) -> Result<(), rusqlite::Error> {
        connection.execute(
            "DELETE FROM openmls_encryption_keys 
            WHERE public_key = ?1 
                AND provider_version = ?2 
                AND dmls_epoch_id = ?3",
            params![
                KeyRefWrapper::<C, _>(self.0, PhantomData),
                STORAGE_PROVIDER_VERSION,
                epoch_id
            ],
        )?;
        Ok(())
    }
}
