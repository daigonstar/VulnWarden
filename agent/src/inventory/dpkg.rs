//! Debian, Ubuntu and derivatives: reads /var/lib/dpkg/status directly.
//!
//! The Debian and Ubuntu security trackers list *source* packages, so the
//! `Source:` field (which may carry its own version in brackets, as in
//! `Source: openssl (3.0.15-1)`) is reported alongside each binary package.

use super::Package;
use std::path::Path;

pub fn installed(root: &Path) -> Result<Vec<Package>, String> {
    let path = root.join("var/lib/dpkg/status");
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(parse_status(&text))
}

pub fn parse_status(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        let (mut name, mut version, mut source, mut status, mut arch) =
            (None, None, None, None, None);
        for line in stanza.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue; // continuation of a multi-line field
            }
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim().to_string();
                match k {
                    "Package" => name = Some(v),
                    "Version" => version = Some(v),
                    "Source" => source = Some(v),
                    "Status" => status = Some(v),
                    "Architecture" => arch = Some(v),
                    _ => {}
                }
            }
        }
        // Only fully installed packages; removed-but-configured ones linger here.
        if status.as_deref().map(|s| s.ends_with(" installed")) != Some(true) {
            continue;
        }
        let (Some(name), Some(version)) = (name, version) else {
            continue;
        };
        let (src_name, src_version) = match source {
            Some(s) => match s.split_once(' ') {
                Some((n, v)) => (
                    n.to_string(),
                    v.trim().trim_matches(|c| c == '(' || c == ')').to_string(),
                ),
                None => (s, version.clone()),
            },
            None => (name.clone(), version.clone()),
        };
        out.push(Package {
            name,
            version,
            arch,
            source: Some(src_name),
            source_version: Some(src_version),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Package: libssl3t64
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.13-0ubuntu3.4
Description: x
 more text

Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2+b7
Source: bash (5.2.15-2)

Package: oldthing
Status: deinstall ok config-files
Version: 1.0
";

    #[test]
    fn parses_status() {
        let p = parse_status(STATUS);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "bash");
        assert_eq!(p[0].source.as_deref(), Some("bash"));
        assert_eq!(p[0].source_version.as_deref(), Some("5.2.15-2"));
        assert_eq!(p[1].name, "libssl3t64");
        assert_eq!(p[1].source.as_deref(), Some("openssl"));
        assert_eq!(p[1].source_version.as_deref(), Some("3.0.13-0ubuntu3.4"));
    }
}
