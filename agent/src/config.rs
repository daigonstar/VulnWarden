//! Agent configuration and credentials on disk.
//!
//! /etc/vulnwarden/agent.toml      server URL and how to trust it (not secret)
//! /var/lib/vulnwarden/credentials.json   this device's id and key (secret,
//!                                        readable only by the agent's user)

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const CONFIG_DIR: &str = "/etc/vulnwarden";
pub const STATE_DIR: &str = "/var/lib/vulnwarden";

pub fn config_path() -> PathBuf {
    Path::new(CONFIG_DIR).join("agent.toml")
}

pub fn credentials_path() -> PathBuf {
    Path::new(STATE_DIR).join("credentials.json")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// Base URL of the server's agent port, e.g. https://vulnwarden.lan:8443
    pub server: String,
    /// "sha256//<base64>" hash of the server's public key. When set, the
    /// agent trusts exactly that key and nothing else. When empty, the
    /// server must have a certificate from a public CA.
    #[serde(default)]
    pub pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub device_id: String,
    pub device_key: String,
}

pub fn load_config(path: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn save_config(path: &Path, cfg: &Config) -> Result<(), String> {
    let text = format!(
        "# VulnWarden agent. Written by `vulnwarden-agent enrol`.\n{}",
        toml::to_string(cfg).map_err(|e| e.to_string())?
    );
    write_file(path, text.as_bytes(), 0o644, 0o755)
}

pub fn load_credentials(path: &Path) -> Result<Credentials, String> {
    let text = fs::read_to_string(path).map_err(|e| {
        format!(
            "reading {}: {e} (has this device been enrolled? run `vulnwarden-agent enrol`)",
            path.display()
        )
    })?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn save_credentials(path: &Path, creds: &Credentials) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(creds).map_err(|e| e.to_string())?;
    write_file(path, &text, 0o600, 0o700)
}

/// Write atomically (temp file + rename) with the given mode from the start,
/// so a secret is never briefly world-readable. The parent directory is
/// created if needed and given `dir_mode` whatever the umask.
pub fn write_file(path: &Path, data: &[u8], mode: u32, dir_mode: u32) -> Result<(), String> {
    let dir = path.parent().ok_or("bad path")?;
    if !dir.is_dir() {
        fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode))
            .map_err(|e| format!("chmod {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            server: "https://vw.lan:8443".into(),
            pin: "sha256//abc=".into(),
        };
        let p = dir.path().join("etc/agent.toml");
        save_config(&p, &cfg).unwrap();
        assert_eq!(load_config(&p).unwrap(), cfg);

        let c = dir.path().join("state/credentials.json");
        save_credentials(
            &c,
            &Credentials {
                device_id: "d".into(),
                device_key: "k".into(),
            },
        )
        .unwrap();
        assert_eq!(
            fs::metadata(&c).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(c.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(load_credentials(&c).unwrap().device_key, "k");
    }
}
