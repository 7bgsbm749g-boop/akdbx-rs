//! A secret-withholding KeePass autofill broker for local agents.

pub mod group_tags;
pub mod hardware_key;
pub mod json;
pub mod persistence;
#[cfg(target_os = "linux")]
pub mod posix_acl;
pub mod protocol;
pub mod reasons;
pub mod runtime;
#[cfg(test)]
mod testing;
pub mod unlock_keys;
pub mod vault_lock;
pub mod versions;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
