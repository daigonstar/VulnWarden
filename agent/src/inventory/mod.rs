//! What the agent reports: OS details and installed packages.
//!
//! Everything here only reads files or runs read-only queries (`rpm -qa`).
//! Nothing is installed, upgraded or changed. Each package manager has its
//! own module; the server decides which vulnerability data applies, so the
//! agent sends raw facts and no distro-specific logic lives here beyond
//! parsing.

pub mod apk;
pub mod dpkg;
pub mod os_release;
pub mod pacman;
pub mod rpm;
pub mod system;

use serde::Serialize;
use std::path::Path;

/// One installed package.
///
/// `source` and `source_version` name the source package it was built from
/// when the package manager records it (Debian source package, RPM source
/// RPM, Arch pkgbase, Alpine origin). Distro trackers often list source
/// packages, so the server matches on both names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub agent_version: &'static str,
    pub hostname: String,
    pub machine_id: Option<String>,
    pub os: os_release::OsRelease,
    pub kernel: Option<String>,
    pub arch: &'static str,
    /// pacman, dpkg, rpm or apk.
    pub pkg_format: &'static str,
    pub ubuntu_pro: Option<bool>,
    pub reboot_required: bool,
    /// Arch only: timestamp of the last `pacman -Syu`, as written in pacman.log.
    pub last_full_upgrade: Option<String>,
    pub packages: Vec<Package>,
}

/// Which package manager owns this system. The first one whose database
/// exists wins; a Debian box with rpm installed is still a dpkg system.
pub fn detect_format(root: &Path) -> Option<&'static str> {
    if root.join("var/lib/pacman/local").is_dir() {
        Some("pacman")
    } else if root.join("var/lib/dpkg/status").is_file() {
        Some("dpkg")
    } else if root.join("lib/apk/db/installed").is_file() {
        Some("apk")
    } else if root.join("var/lib/rpm").is_dir() || root.join("usr/lib/sysimage/rpm").is_dir() {
        Some("rpm")
    } else {
        None
    }
}

pub fn collect() -> Result<Report, String> {
    let root = Path::new("/");
    let pkg_format = detect_format(root)
        .ok_or("no supported package manager found (pacman, dpkg, rpm or apk)")?;
    let packages = match pkg_format {
        "pacman" => pacman::installed(root)?,
        "dpkg" => dpkg::installed(root)?,
        "apk" => apk::installed(root)?,
        _ => rpm::installed()?,
    };
    let os = os_release::read(root);
    let ubuntu_pro = if os.id == "ubuntu" || os.id_like.iter().any(|l| l == "ubuntu") {
        Some(system::ubuntu_pro_attached(root))
    } else {
        None
    };
    let kernel = system::kernel_release();
    Ok(Report {
        agent_version: env!("CARGO_PKG_VERSION"),
        hostname: system::hostname(),
        machine_id: system::machine_id(root),
        reboot_required: system::reboot_required(root, kernel.as_deref()),
        kernel,
        arch: std::env::consts::ARCH,
        pkg_format,
        ubuntu_pro,
        last_full_upgrade: if pkg_format == "pacman" {
            pacman::last_full_upgrade(root)
        } else {
            None
        },
        os,
        packages,
    })
}
