use std::{borrow::Borrow, ops::Deref as _};

use openmls_traits::dmls_traits::{DmlsEpoch, DmlsStorageProvider};
use rusqlite::{params, Connection};

use crate::{Codec, SqliteStorageProvider, STORAGE_PROVIDER_VERSION};

impl<C: Codec, ConnectionRef: Borrow<Connection>> DmlsStorageProvider<STORAGE_PROVIDER_VERSION>
    for SqliteStorageProvider<C, ConnectionRef>
{
    fn storage_provider_for_epoch(&self, epoch: DmlsEpoch) -> Self {
        self.clone_with_epoch(epoch)
    }

    fn clone_epoch_data(&self, destination_epoch: &DmlsEpoch) -> Result<(), Self::Error> {
        let connection_guard = self.connection.lock().unwrap();
        let connection = connection_guard.deref().borrow();
        clone_encryption_key_pairs(connection, self.epoch(), destination_epoch)?;
        clone_group_data(connection, self.epoch(), destination_epoch)?;
        clone_message_secrets(connection, self.epoch(), destination_epoch)?;
        clone_epoch_key_pairs(connection, self.epoch(), destination_epoch)?;
        clone_own_leaf_nodes(connection, self.epoch(), destination_epoch)?;
        clone_proposals(connection, self.epoch(), destination_epoch)?;

        Ok(())
    }

    fn delete_epoch_data(&self) -> Result<(), Self::Error> {
        let connection_guard = self.connection.lock().unwrap();
        let connection = connection_guard.deref().borrow();
        let epoch_id = self.epoch();

        delete_encryption_key_pairs(connection, epoch_id)?;
        delete_group_data(connection, epoch_id)?;
        delete_message_secrets(connection, epoch_id)?;
        delete_epoch_key_pairs(connection, epoch_id)?;
        delete_own_leaf_nodes(connection, epoch_id)?;
        delete_proposals(connection, epoch_id)?;

        Ok(())
    }

    fn epoch(&self) -> &DmlsEpoch {
        &self.epoch
    }

    /// An entry of `retain` is a public key as the codec `C` serialises it.
    fn gc_encryption_keys_except(&self, retain: &[Vec<u8>]) -> Result<(), Self::Error> {
        // Sweeps `openmls_encryption_keys`, which `delete_epoch_data` never
        // touches (see `delete_encryption_key_pairs`). An entry of `retain`
        // is compared with the `public_key` column, which holds the key as
        // the codec serialises it. The set goes through a temporary table
        // because a statement cannot bind a list to `NOT IN`.
        let connection_guard = self.connection.lock().unwrap();
        let connection = connection_guard.deref().borrow();
        let tx = connection.unchecked_transaction()?;
        tx.execute(
            "CREATE TEMP TABLE IF NOT EXISTS _gc_retain_keys (public_key BLOB PRIMARY KEY)",
            [],
        )?;
        tx.execute("DELETE FROM _gc_retain_keys", [])?;
        {
            let mut stmt =
                tx.prepare("INSERT OR IGNORE INTO _gc_retain_keys (public_key) VALUES (?1)")?;
            for pk in retain {
                stmt.execute(params![pk])?;
            }
        }
        // Not filtered by provider_version: rows of other versions are
        // swept too.
        let deleted = tx.execute(
            "DELETE FROM openmls_encryption_keys
             WHERE public_key NOT IN (SELECT public_key FROM _gc_retain_keys)",
            [],
        )?;
        tx.execute("DELETE FROM _gc_retain_keys", [])?;
        tx.commit()?;
        if deleted > 0 {
            log::debug!(
                "DMLS encryption-keys GC: deleted {deleted} key pairs, \
                 retain set of {}",
                retain.len()
            );
        }
        Ok(())
    }
}

fn clone_encryption_key_pairs(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    // `OR IGNORE`: see comment on `StorableEncryptionKeyPairRef::store`.
    // Duplicates by `public_key` are fine; we just want to ensure the row
    // exists, not double-write.
    connection.execute(
        "INSERT OR IGNORE INTO openmls_encryption_keys (public_key, key_pair, provider_version, dmls_epoch_id)
        SELECT public_key, key_pair, provider_version, ?1
        FROM openmls_encryption_keys
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_encryption_key_pairs(
    connection: &Connection,
    _epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    // No-op intentionally: the `openmls_encryption_keys` table uses
    // `public_key` as its PRIMARY KEY (global across DMLS slices), so each
    // HPKE key only ever exists in one row. The clone-then-delete dance in
    // `merge_staged_commit` would otherwise eliminate keys we still need
    // (e.g. Carol's self-updated leaf keypair gets staged with
    // `dmls_epoch_id=temp_new_epoch`, the clone to the final epoch is a
    // no-op due to the PK constraint + `OR IGNORE`, and then the
    // `delete_epoch_data(temp_new_epoch)` cleanup removes the only row —
    // breaking later fork-merge UpdateOther receivers who need that key).
    //
    // Letting keys persist is a small constant per-self-update overhead;
    // a deferred GC sweep can clean them up later if memory pressure
    // becomes an issue. The slice-scoped delete is preserved for the
    // other slice-partitioned tables in `delete_epoch_data`.
    let _ = connection;
    Ok(())
}

fn clone_group_data(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO openmls_group_data (group_id, dmls_epoch_id, data_type, group_data, provider_version) 
        SELECT group_id, ?1, data_type, group_data, provider_version 
        FROM openmls_group_data 
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_group_data(connection: &Connection, epoch_id: &[u8]) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_group_data WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    Ok(())
}

fn clone_message_secrets(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO openmls_message_secrets_head (group_id, dmls_epoch_id, head, provider_version)
        SELECT group_id, ?1, head, provider_version
        FROM openmls_message_secrets_head
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    connection.execute(
        "INSERT INTO openmls_past_epoch_trees (group_id, dmls_epoch_id, epoch_id, tree, provider_version)
        SELECT group_id, ?1, epoch_id, tree, provider_version
        FROM openmls_past_epoch_trees
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_message_secrets(connection: &Connection, epoch_id: &[u8]) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_message_secrets_head WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    connection.execute(
        "DELETE FROM openmls_past_epoch_trees WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    Ok(())
}

fn clone_epoch_key_pairs(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO openmls_epoch_keys_pairs (group_id, epoch_id, leaf_index, key_pairs, provider_version, dmls_epoch_id) 
        SELECT group_id, epoch_id, leaf_index, key_pairs, provider_version, ?1 
        FROM openmls_epoch_keys_pairs 
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_epoch_key_pairs(connection: &Connection, epoch_id: &[u8]) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_epoch_keys_pairs WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    Ok(())
}

fn clone_own_leaf_nodes(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO openmls_own_leaf_nodes (group_id, leaf_node, provider_version, dmls_epoch_id) 
        SELECT group_id, leaf_node, provider_version, ?1 
        FROM openmls_own_leaf_nodes 
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_own_leaf_nodes(connection: &Connection, epoch_id: &[u8]) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_own_leaf_nodes WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    Ok(())
}

fn clone_proposals(
    connection: &Connection,
    origin_epoch_id: &[u8],
    destination_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO openmls_proposals (group_id, dmls_epoch_id, proposal_ref, proposal, provider_version) 
        SELECT group_id, ?1, proposal_ref, proposal, provider_version 
        FROM openmls_proposals 
        WHERE dmls_epoch_id = ?2",
        params![destination_epoch_id, origin_epoch_id],
    )?;
    Ok(())
}

fn delete_proposals(connection: &Connection, epoch_id: &[u8]) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_proposals WHERE dmls_epoch_id = ?1",
        params![epoch_id],
    )?;
    Ok(())
}
