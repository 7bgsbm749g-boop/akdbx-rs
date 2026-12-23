//! The capture pipe and the registry of Windows are not available in this build.

use super::{Browser, Config, ImportError, Result, Trusted, refuse};
use crate::json::Value;
use std::path::{Path, PathBuf};

const UNAVAILABLE: &str = "private import is not available on this platform";

/// How to register the host for one browser.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub extension_id: Option<String>,
    pub origin: Option<String>,
    pub socket: Option<PathBuf>,
}

pub fn config_path(browser: Browser) -> PathBuf {
    let name =
        if browser == Browser::Firefox { "browser-import-firefox.json" } else { "browser-import.json" };
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("akdbx").join(name)
}

pub fn load_config(_path: &Path) -> Result<Config> {
    refuse(UNAVAILABLE)
}

pub fn capture(_message: &Value, _config: &Config, _trusted: Option<&Trusted>) -> Result<()> {
    refuse(UNAVAILABLE)
}

pub fn install_host(_browser: Browser, _options: &InstallOptions, _trusted: Option<&Trusted>) -> Result<()> {
    Err(ImportError::Refused(UNAVAILABLE.into()))
}

pub fn uninstall_host(_browser: Browser) -> Result<()> {
    refuse(UNAVAILABLE)
}
