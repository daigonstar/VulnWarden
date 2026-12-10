//! Fedora, RHEL, Rocky, Alma, openSUSE: asks `rpm` (read-only query).
//!
//! The RPM database is SQLite or Berkeley DB depending on the release, so
//! unlike the other package managers it is not parsed directly.

use super::Package;
use std::process::Command;

const QUERY: &str = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n";

pub fn installed() -> Result<Vec<Package>, String> {
    let out = Command::new("rpm")
        .args(["-qa", "--queryformat", QUERY])
        .output()
        .map_err(|e| format!("running rpm: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rpm -qa failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(parse_query(&String::from_utf8_lossy(&out.stdout)))
}

pub fn parse_query(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 6 || f[0] == "gpg-pubkey" {
            continue; // imported signing keys show up as fake packages
        }
        let epoch = match f[1] {
            "(none)" | "" | "0" => String::new(),
            e => format!("{e}:"),
        };
        let version = format!("{epoch}{}-{}", f[2], f[3]);
        let source = source_name(f[5]);
        out.push(Package {
            name: f[0].to_string(),
            source_version: source.as_ref().map(|_| version.clone()),
            version,
            arch: Some(f[4].to_string()).filter(|a| a != "(none)"),
            source,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// "openssl-3.0.7-27.el9.src.rpm" -> "openssl".
fn source_name(srpm: &str) -> Option<String> {
    let base = srpm
        .strip_suffix(".src.rpm")
        .or_else(|| srpm.strip_suffix(".nosrc.rpm"))?;
    let (rest, _release) = base.rsplit_once('-')?;
    let (name, _version) = rest.rsplit_once('-')?;
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query() {
        let text = "openssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n\
                    gpg-pubkey\t(none)\tfd431d51\t4ae0493b\t(none)\t(none)\n\
                    bash\t(none)\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n";
        let p = parse_query(text);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "bash");
        assert_eq!(p[0].version, "5.1.8-9.el9");
        assert_eq!(p[1].version, "1:3.0.7-27.el9");
        assert_eq!(p[1].source.as_deref(), Some("openssl"));
    }

    #[test]
    fn source_names() {
        assert_eq!(
            source_name("python3.12-3.12.5-2.el9.src.rpm").as_deref(),
            Some("python3.12")
        );
        assert_eq!(source_name("(none)"), None);
    }
}
