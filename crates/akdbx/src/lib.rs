//! A secret-withholding KeePass autofill broker for local agents.

pub mod admission;
pub mod android_attestation;
pub mod android_lifecycle;
pub mod android_remote;
pub mod android_route;
pub mod android_worker;
pub mod args;
pub mod broker;
pub mod broker_identity;
pub mod broker_name;
pub mod browser_card;
pub mod browser_code;
pub mod browser_identity;
pub mod browser_import;
pub mod browser_password;
pub mod browser_slots;
pub mod card_hit_test;
pub mod card_processor;
pub mod cards;
pub mod cdp_peer;
pub mod cli;
pub mod client_trust;
pub mod clock;
pub mod desktop_lock;
pub mod devtools_handoff;
pub mod entries;
pub mod extension_host;
pub mod extension_route;
pub mod failure;
pub mod field_pin;
pub mod field_rules;
pub mod field_targets;
pub mod fill_approvals;
pub mod fill_log;
pub mod firefox_signing;
pub mod group_selection;
pub mod group_tags;
pub mod hardware_key;
pub mod identities;
pub mod import_totp;
pub mod json;
#[cfg(unix)]
pub mod launch_agent;
pub mod leveldb_raw;
#[cfg(target_os = "linux")]
pub mod linux_fields;
pub mod local_https;
#[cfg(unix)]
pub mod lock_watch;
#[cfg(unix)]
pub mod macos;
#[cfg(unix)]
pub mod macos_acl;
pub mod macos_fields;
#[cfg(unix)]
pub mod macos_lock_helper;
pub mod memory_guard;
pub mod merge;
pub mod mobile;
pub mod namecheap;
pub mod native_fields;
pub mod native_merge;
pub mod notifications;
pub mod page_html;
pub mod page_results;
pub mod page_shape;
pub mod page_url;
pub mod passkey_window;
pub mod passkeys;
pub mod password_frames;
pub mod paths;
pub mod percent;
pub mod persistence;
pub mod plist;
#[cfg(target_os = "linux")]
pub mod posix_acl;
pub mod processor_list;
pub mod processor_records;
pub mod profile_reset;
pub mod protocol;
pub mod public_suffix;
pub mod quick_unlock;
pub mod random;
pub mod reasons;
pub mod relay;
#[cfg(target_os = "linux")]
pub mod restart_handoff;
pub mod runtime;
pub mod secrets_capture;
pub mod selection;
pub mod sink_helper;
pub mod site_access;
pub mod site_access_server;
pub mod site_url;
pub mod sms;
pub mod ssh_agent;
pub mod ssh_keys;
pub mod target;
pub mod target_error;
#[cfg(test)]
mod testing;
pub mod text;
pub mod threads;
pub mod totp;
pub mod totp_capture;
#[cfg(unix)]
mod unix_wait;
pub mod unlock_keys;
#[cfg(unix)]
pub mod users;
pub mod vault_lock;
pub mod versions;
pub mod web;
pub mod windows;
#[cfg(windows)]
pub mod windows_fields;
#[cfg(windows)]
mod windows_uia;
pub mod writes;
mod zip;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
