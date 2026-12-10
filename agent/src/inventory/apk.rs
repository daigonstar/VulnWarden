//! Alpine: reads apk's installed database, /lib/apk/db/installed.
//!
//! Records are separated by blank lines; each line is `<letter>:<value>`.
//! P = name, V = version, A = architecture, o = origin (source) package.

use super::Package;
use std::path::Path;

pub fn installed(root: &Path) -> Result<Vec<Package>, String> {
    let path = root.join("lib/apk/db/installed");
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(parse_installed(&text))
}

pub fn parse_installed(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for record in text.split("\n\n") {
        let (mut name, mut version, mut arch, mut origin) = (None, None, None, None);
        for line in record.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let v = Some(v.to_string());
                match k {
                    "P" => name = v,
                    "V" => version = v,
                    "A" => arch = v,
                    "o" => origin = v,
                    _ => {}
                }
            }
        }
        if let (Some(name), Some(version)) = (name, version) {
            out.push(Package {
                name,
                source_version: origin.as_ref().map(|_| version.clone()),
                version,
                arch,
                source: origin,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_installed() {
        let text = "C:Q1abc=\nP:libcrypto3\nV:3.3.2-r1\nA:x86_64\no:openssl\nF:lib\n\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n";
        let p = parse_installed(text);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "libcrypto3");
        assert_eq!(p[0].source.as_deref(), Some("openssl"));
        assert_eq!(p[0].version, "3.3.2-r1");
    }
}
