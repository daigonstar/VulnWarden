//! Installing and removing the background service, for systemd or OpenRC.
//!
//! The service runs `vulnwarden-agent run` as an unprivileged system user
//! called `vulnwarden`, which can read package databases but owns nothing
//! except its own credentials file.

use crate::config::{self, CONFIG_DIR, STATE_DIR};
use std::path::Path;
use std::process::Command;

pub const USER: &str = "vulnwarden";
const SYSTEMD_UNIT: &str = include_str!("../packaging/vulnwarden-agent.service");
const OPENRC_SCRIPT: &str = include_str!("../packaging/vulnwarden-agent.openrc");
const SYSTEMD_PATH: &str = "/etc/systemd/system/vulnwarden-agent.service";
const OPENRC_PATH: &str = "/etc/init.d/vulnwarden-agent";
const OPENRC_LOG: &str = "/var/log/vulnwarden-agent.log";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitSystem {
    Systemd,
    OpenRc,
}

pub fn detect_init() -> Option<InitSystem> {
    if Path::new("/run/systemd/system").is_dir() {
        Some(InitSystem::Systemd)
    } else if Path::new("/sbin/openrc-run").exists() {
        Some(InitSystem::OpenRc)
    } else {
        None
    }
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .map_err(|e| format!("running {cmd}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd} {} failed ({status})", args.join(" ")))
    }
}

fn have(cmd: &str) -> bool {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(cmd).exists())
}

/// uid and gid of a user, from /etc/passwd.
fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    })
}

fn ensure_user() -> Result<(u32, u32), String> {
    if let Some(ids) = lookup_user(USER) {
        return Ok(ids);
    }
    if have("useradd") {
        run(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                STATE_DIR,
                "--shell",
                "/sbin/nologin",
                "--comment",
                "VulnWarden agent",
                USER,
            ],
        )?;
    } else if have("adduser") {
        // BusyBox (Alpine)
        let _ = run("addgroup", &["-S", USER]);
        run(
            "adduser",
            &[
                "-S",
                "-D",
                "-H",
                "-h",
                STATE_DIR,
                "-s",
                "/sbin/nologin",
                "-G",
                USER,
                USER,
            ],
        )?;
    } else {
        return Err("cannot create the vulnwarden user: neither useradd nor adduser found".into());
    }
    lookup_user(USER)
        .ok_or_else(|| "created the vulnwarden user but cannot find it in /etc/passwd".into())
}

fn exe_path() -> Result<String, String> {
    let p = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(p.to_string_lossy().into_owned())
}

pub fn install(credentials: &Path) -> Result<InitSystem, String> {
    let (uid, gid) = ensure_user()?;
    // Only the agent's user may read the device key.
    let state_dir = credentials.parent().unwrap_or(Path::new(STATE_DIR));
    std::os::unix::fs::chown(state_dir, Some(uid), Some(gid))
        .map_err(|e| format!("chown {}: {e}", state_dir.display()))?;
    std::os::unix::fs::chown(credentials, Some(uid), Some(gid))
        .map_err(|e| format!("chown {}: {e}", credentials.display()))?;
    let init = detect_init().ok_or(
        "no systemd or OpenRC found. The vulnwarden user is ready: start `vulnwarden-agent run` as that \
         user from your init system or a container entrypoint.",
    )?;
    let bin = exe_path()?;
    match init {
        InitSystem::Systemd => {
            config::write_file(
                Path::new(SYSTEMD_PATH),
                SYSTEMD_UNIT.replace("@BIN@", &bin).as_bytes(),
                0o644,
                0o755,
            )?;
            run("systemctl", &["daemon-reload"])?;
            run(
                "systemctl",
                &["enable", "--now", "vulnwarden-agent.service"],
            )?;
            // Pick up a new binary or config when re-installing.
            run("systemctl", &["restart", "vulnwarden-agent.service"])?;
        }
        InitSystem::OpenRc => {
            config::write_file(
                Path::new(OPENRC_PATH),
                OPENRC_SCRIPT.replace("@BIN@", &bin).as_bytes(),
                0o755,
                0o755,
            )?;
            config::write_file(Path::new(OPENRC_LOG), b"", 0o640, 0o755)?;
            std::os::unix::fs::chown(OPENRC_LOG, Some(uid), Some(gid))
                .map_err(|e| e.to_string())?;
            run("rc-update", &["add", "vulnwarden-agent", "default"])?;
            run("rc-service", &["vulnwarden-agent", "restart"])?;
        }
    }
    Ok(init)
}

/// Remove the service, configuration, credentials, user and (when it lives
/// in /usr/local/bin) the binary. Revoke the device in the dashboard too.
pub fn uninstall() -> Vec<String> {
    let mut notes = Vec::new();
    match detect_init() {
        Some(InitSystem::Systemd) => {
            let _ = run(
                "systemctl",
                &["disable", "--now", "vulnwarden-agent.service"],
            );
            if std::fs::remove_file(SYSTEMD_PATH).is_ok() {
                let _ = run("systemctl", &["daemon-reload"]);
                notes.push(format!("removed {SYSTEMD_PATH}"));
            }
        }
        Some(InitSystem::OpenRc) => {
            let _ = run("rc-service", &["vulnwarden-agent", "stop"]);
            let _ = run("rc-update", &["del", "vulnwarden-agent", "default"]);
            if std::fs::remove_file(OPENRC_PATH).is_ok() {
                notes.push(format!("removed {OPENRC_PATH}"));
            }
            let _ = std::fs::remove_file(OPENRC_LOG);
        }
        None => {}
    }
    for dir in [CONFIG_DIR, STATE_DIR] {
        if std::fs::remove_dir_all(dir).is_ok() {
            notes.push(format!("removed {dir}"));
        }
    }
    if lookup_user(USER).is_some() {
        let ok = if have("userdel") {
            run("userdel", &[USER])
        } else {
            run("deluser", &[USER])
        };
        if ok.is_ok() {
            notes.push(format!("removed user {USER}"));
        }
    }
    if let Ok(bin) = std::env::current_exe() {
        if bin.starts_with("/usr/local/bin") && std::fs::remove_file(&bin).is_ok() {
            notes.push(format!("removed {}", bin.display()));
        }
    }
    notes
}
