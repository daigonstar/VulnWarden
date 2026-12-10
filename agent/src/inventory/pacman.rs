//! Arch Linux and derivatives: reads pacman's local database directly.
//!
//! Each installed package has a directory /var/lib/pacman/local/<name>-<ver>/
//! holding a `desc` file of `%FIELD%` headers followed by values.

use super::Package;
use std::path::Path;

pub fn installed(root: &Path) -> Result<Vec<Package>, String> {
    let dir = root.join("var/lib/pacman/local");
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let desc = entry.path().join("desc");
        if let Ok(text) = std::fs::read_to_string(&desc) {
            if let Some(p) = parse_desc(&text) {
                out.push(p);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn parse_desc(text: &str) -> Option<Package> {
    let (mut name, mut version, mut base, mut arch) = (None, None, None, None);
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let slot = match line.trim() {
            "%NAME%" => &mut name,
            "%VERSION%" => &mut version,
            "%BASE%" => &mut base,
            "%ARCH%" => &mut arch,
            _ => continue,
        };
        *slot = lines
            .next()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
    }
    let version = version?;
    Some(Package {
        name: name?,
        source_version: base.as_ref().map(|_| version.clone()),
        version,
        arch,
        source: base,
    })
}

/// When pacman last started a full system upgrade (`pacman -Syu`).
///
/// Arch only supports full upgrades, so this says how out of date the
/// machine is better than any single package does. Returns the timestamp
/// exactly as pacman logged it; the server parses it.
pub fn last_full_upgrade(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("var/log/pacman.log")).ok()?;
    text.lines()
        .rev()
        .find(|l| l.contains("[PACMAN] starting full system upgrade"))
        .and_then(|l| l.strip_prefix('['))
        .and_then(|l| l.split_once(']'))
        .map(|(ts, _)| ts.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desc() {
        let text = "%NAME%\nlib32-openssl\n\n%VERSION%\n1:3.4.0-1\n\n%BASE%\nlib32-openssl\n\n%DESC%\nx\n\n%ARCH%\nx86_64\n";
        let p = parse_desc(text).unwrap();
        assert_eq!(p.name, "lib32-openssl");
        assert_eq!(p.version, "1:3.4.0-1");
        assert_eq!(p.arch.as_deref(), Some("x86_64"));
        assert_eq!(p.source.as_deref(), Some("lib32-openssl"));
    }

    #[test]
    fn finds_last_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/log")).unwrap();
        std::fs::write(
            dir.path().join("var/log/pacman.log"),
            "[2026-11-01T10:00:00+0000] [PACMAN] starting full system upgrade\n\
             [2026-12-01T09:30:12+0000] [PACMAN] Running 'pacman -Syu'\n\
             [2026-12-01T09:30:12+0000] [PACMAN] starting full system upgrade\n\
             [2026-12-02T08:00:00+0000] [PACMAN] Running 'pacman -S vim'\n",
        )
        .unwrap();
        assert_eq!(
            last_full_upgrade(dir.path()).as_deref(),
            Some("2026-12-01T09:30:12+0000")
        );
    }
}
