//! /etc/os-release (or /usr/lib/os-release), see os-release(5).

use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct OsRelease {
    pub id: String,
    pub id_like: Vec<String>,
    pub version_id: Option<String>,
    pub version_codename: Option<String>,
    /// Set by Ubuntu and its derivatives (Mint, Pop!_OS, ...).
    pub ubuntu_codename: Option<String>,
    pub pretty_name: Option<String>,
}

pub fn read(root: &Path) -> OsRelease {
    for p in ["etc/os-release", "usr/lib/os-release"] {
        if let Ok(text) = std::fs::read_to_string(root.join(p)) {
            return parse(&text);
        }
    }
    OsRelease {
        id: "linux".into(),
        ..Default::default()
    }
}

pub fn parse(text: &str) -> OsRelease {
    let mut kv = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), unquote(v.trim()));
        }
    }
    let get = |k: &str| kv.get(k).filter(|v| !v.is_empty()).cloned();
    OsRelease {
        id: get("ID").unwrap_or_else(|| "linux".into()).to_lowercase(),
        id_like: get("ID_LIKE")
            .map(|s| s.split_whitespace().map(|w| w.to_lowercase()).collect())
            .unwrap_or_default(),
        version_id: get("VERSION_ID"),
        version_codename: get("VERSION_CODENAME"),
        ubuntu_codename: get("UBUNTU_CODENAME"),
        pretty_name: get("PRETTY_NAME"),
    }
}

/// Values may be bare or wrapped in single or double quotes, with
/// backslash escapes inside double quotes.
fn unquote(v: &str) -> String {
    let bytes = v.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        let inner = &v[1..v.len() - 1];
        if bytes[0] == b'"' {
            let mut out = String::new();
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                } else {
                    out.push(c);
                }
            }
            return out;
        }
        return inner.to_string();
    }
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arch() {
        let os =
            parse("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n");
        assert_eq!(os.id, "arch");
        assert_eq!(os.version_id, None);
        assert_eq!(os.pretty_name.as_deref(), Some("Arch Linux"));
    }

    #[test]
    fn parses_mint() {
        let os = parse("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nUBUNTU_CODENAME=noble\n# comment\n");
        assert_eq!(os.id, "linuxmint");
        assert_eq!(os.id_like, vec!["ubuntu", "debian"]);
        assert_eq!(os.ubuntu_codename.as_deref(), Some("noble"));
    }

    #[test]
    fn unquotes() {
        assert_eq!(unquote("'a b'"), "a b");
        assert_eq!(unquote("\"a \\\"b\\\"\""), "a \"b\"");
        assert_eq!(unquote("plain"), "plain");
    }
}
