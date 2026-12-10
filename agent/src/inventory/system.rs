//! Host facts: hostname, machine id, running kernel, reboot needed, Ubuntu Pro.

use std::path::Path;

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn hostname() -> String {
    read_trimmed(Path::new("/proc/sys/kernel/hostname"))
        .or_else(|| read_trimmed(Path::new("/etc/hostname")))
        .unwrap_or_else(|| "unknown".into())
}

/// systemd's machine id, stable across reboots and reinstalls of the agent,
/// so re-enrolling a machine updates its existing device entry.
pub fn machine_id(root: &Path) -> Option<String> {
    read_trimmed(&root.join("etc/machine-id"))
        .or_else(|| read_trimmed(&root.join("var/lib/dbus/machine-id")))
}

pub fn kernel_release() -> Option<String> {
    read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
}

/// True when the system says a reboot is pending (Debian/Ubuntu write
/// /run/reboot-required), or when the running kernel's modules are gone,
/// which is what happens on Arch and most others after a kernel upgrade.
pub fn reboot_required(root: &Path, kernel: Option<&str>) -> bool {
    if root.join("run/reboot-required").exists() || root.join("var/run/reboot-required").exists() {
        return true;
    }
    let Some(k) = kernel else { return false };
    let modules = [root.join("usr/lib/modules"), root.join("lib/modules")];
    // Containers and some minimal systems have no installed kernels at all
    // (an empty or missing modules directory): nothing to compare with.
    let any_kernel = modules.iter().any(|m| {
        std::fs::read_dir(m)
            .map(|mut d| d.any(|e| e.map(|e| e.path().is_dir()).unwrap_or(false)))
            .unwrap_or(false)
    });
    any_kernel && !modules.iter().any(|m| m.join(k).is_dir())
}

/// Whether this Ubuntu machine is attached to Ubuntu Pro (ESM updates).
pub fn ubuntu_pro_attached(root: &Path) -> bool {
    std::fs::read_to_string(root.join("var/lib/ubuntu-advantage/status.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("attached").and_then(|a| a.as_bool()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reboot_detection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(!reboot_required(root, Some("6.12.1-arch1-1")));
        std::fs::create_dir_all(root.join("usr/lib/modules")).unwrap();
        assert!(
            !reboot_required(root, Some("6.12.1-arch1-1")),
            "empty modules dir: container"
        );
        std::fs::create_dir_all(root.join("usr/lib/modules/6.12.2-arch1-1")).unwrap();
        assert!(reboot_required(root, Some("6.12.1-arch1-1")));
        std::fs::create_dir_all(root.join("usr/lib/modules/6.12.1-arch1-1")).unwrap();
        assert!(!reboot_required(root, Some("6.12.1-arch1-1")));
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::write(root.join("run/reboot-required"), "").unwrap();
        assert!(reboot_required(root, Some("6.12.1-arch1-1")));
    }
}
