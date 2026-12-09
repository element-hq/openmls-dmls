//! This module and its submodules contain the structs and implementations required to
//! create DMLS groups and process DMLS messages.

pub mod dmls_group;
pub mod dmls_message;
pub mod wrappers;

/// How many devices can share a leaf, and the slot of one that only reads.
pub use crate::tree::secret_tree::{LISTEN, SLOTS};
