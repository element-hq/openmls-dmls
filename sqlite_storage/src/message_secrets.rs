//! Message secrets stored in two tables: per group, a head (the current
//! epoch's secrets and the list of retained past epochs) and one row per
//! retained past epoch's secret tree.

use std::marker::PhantomData;

use openmls_traits::storage::{Entity, Key};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::{
    codec::Codec,
    wrappers::{EntityWrapper, KeyRefWrapper},
    STORAGE_PROVIDER_VERSION,
};

pub(super) fn store_head<C: Codec, GroupId: Key<STORAGE_PROVIDER_VERSION>, Head: Serialize>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    head: &Head,
    dmls_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    let head_bytes =
        C::to_vec(head).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    connection.execute(
        "INSERT OR REPLACE INTO openmls_message_secrets_head
                (group_id, head, provider_version, dmls_epoch_id)
                VALUES (?1, ?2, ?3, ?4)",
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            head_bytes,
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
    )?;
    Ok(())
}

pub(super) fn load_head<
    C: Codec,
    GroupId: Key<STORAGE_PROVIDER_VERSION>,
    Head: Entity<STORAGE_PROVIDER_VERSION>,
>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    dmls_epoch_id: &[u8],
) -> Result<Option<Head>, rusqlite::Error> {
    let mut stmt = connection.prepare(
        "SELECT head FROM openmls_message_secrets_head
        WHERE group_id = ?1 AND provider_version = ?2 AND dmls_epoch_id = ?3",
    )?;
    stmt.query_row(
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
        |row| {
            let EntityWrapper::<C, Head>(head, ..) = row.get(0)?;
            Ok(head)
        },
    )
    .optional()
}

pub(super) fn delete_head<C: Codec, GroupId: Key<STORAGE_PROVIDER_VERSION>>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    dmls_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_message_secrets_head
        WHERE group_id = ?1 AND provider_version = ?2 AND dmls_epoch_id = ?3",
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
    )?;
    Ok(())
}

pub(super) fn store_tree<
    C: Codec,
    GroupId: Key<STORAGE_PROVIDER_VERSION>,
    EpochKey: Key<STORAGE_PROVIDER_VERSION>,
    Tree: Entity<STORAGE_PROVIDER_VERSION>,
>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    epoch: &EpochKey,
    tree: &Tree,
    dmls_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    let tree_bytes =
        C::to_vec(tree).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    connection.execute(
        "INSERT OR REPLACE INTO openmls_past_epoch_trees
                (group_id, epoch_id, tree, provider_version, dmls_epoch_id)
                VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            KeyRefWrapper::<C, _>(epoch, PhantomData),
            tree_bytes,
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
    )?;
    Ok(())
}

pub(super) fn load_tree<
    C: Codec,
    GroupId: Key<STORAGE_PROVIDER_VERSION>,
    EpochKey: Key<STORAGE_PROVIDER_VERSION>,
    Tree: Entity<STORAGE_PROVIDER_VERSION>,
>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    epoch: &EpochKey,
    dmls_epoch_id: &[u8],
) -> Result<Option<Tree>, rusqlite::Error> {
    let mut stmt = connection.prepare(
        "SELECT tree FROM openmls_past_epoch_trees
        WHERE group_id = ?1 AND epoch_id = ?2 AND provider_version = ?3
            AND dmls_epoch_id = ?4",
    )?;
    stmt.query_row(
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            KeyRefWrapper::<C, _>(epoch, PhantomData),
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
        |row| {
            let EntityWrapper::<C, Tree>(tree, ..) = row.get(0)?;
            Ok(tree)
        },
    )
    .optional()
}

pub(super) fn delete_tree<
    C: Codec,
    GroupId: Key<STORAGE_PROVIDER_VERSION>,
    EpochKey: Key<STORAGE_PROVIDER_VERSION>,
>(
    connection: &rusqlite::Connection,
    group_id: &GroupId,
    epoch: &EpochKey,
    dmls_epoch_id: &[u8],
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "DELETE FROM openmls_past_epoch_trees
        WHERE group_id = ?1 AND epoch_id = ?2 AND provider_version = ?3
            AND dmls_epoch_id = ?4",
        params![
            KeyRefWrapper::<C, _>(group_id, PhantomData),
            KeyRefWrapper::<C, _>(epoch, PhantomData),
            STORAGE_PROVIDER_VERSION,
            dmls_epoch_id,
        ],
    )?;
    Ok(())
}
