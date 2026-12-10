//! VulnWarden agent.
//!
//! Reads the installed packages and OS details of a Linux machine and
//! reports them to a VulnWarden server, which works out which known
//! vulnerabilities apply and how to fix them. The agent is read-only: it
//! never installs, upgrades or removes anything.
//!
//!   vulnwarden-agent enrol --server URL --pin PIN --token TOKEN   (once, as root)
//!   vulnwarden-agent install-service                              (once, as root)
//!   vulnwarden-agent run          the background service: report, sleep, repeat
//!   vulnwarden-agent report       report once now
//!   vulnwarden-agent scan         print what would be reported, send nothing

mod client;
mod config;
mod inventory;
mod service;

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "vulnwarden-agent",
    version,
    about = "Reports installed packages to a VulnWarden server"
)]
struct Cli {
    /// Configuration file.
    #[arg(long, global = true, default_value_os_t = config::config_path())]
    config: PathBuf,
    /// Device credentials file.
    #[arg(long, global = true, default_value_os_t = config::credentials_path())]
    credentials: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Register this machine with the server using a one-time token from the dashboard.
    Enrol {
        /// Server agent URL, e.g. https://vulnwarden.lan:8443
        #[arg(long)]
        server: String,
        /// Server key pin shown in the dashboard (sha256//...). Omit only if the
        /// server has a certificate from a public CA.
        #[arg(long, default_value = "")]
        pin: String,
        /// One-time enrolment token from the dashboard.
        #[arg(long)]
        token: String,
    },
    /// Install and start the background service (systemd or OpenRC).
    InstallService,
    /// Run as a service: report, wait the interval the server asks for, repeat.
    Run,
    /// Report once and exit.
    Report,
    /// Print the report as JSON without sending it.
    Scan,
    /// Show the configuration and test the connection.
    Status,
    /// Stop the service and remove the agent, its settings and its user.
    Uninstall,
}

#[derive(Serialize)]
struct EnrolRequest<'a> {
    token: &'a str,
    hostname: String,
    machine_id: Option<String>,
    agent_version: &'static str,
}

#[derive(Deserialize)]
struct EnrolReply {
    device_id: String,
    device_key: String,
}

#[derive(Deserialize)]
struct ReportReply {
    interval_minutes: u64,
    #[serde(default)]
    findings: Option<u64>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        Cmd::Enrol { server, pin, token } => enrol(&cli, server, pin, token),
        Cmd::InstallService => service::install(&cli.credentials).map(|init| {
            println!("Service installed and started ({init:?}).");
        }),
        Cmd::Run => run_forever(&cli),
        Cmd::Report => report_once(&cli).map(|r| {
            println!(
                "Reported. {} findings; next report in {} minutes.",
                r.findings.unwrap_or(0),
                r.interval_minutes
            );
        }),
        Cmd::Scan => inventory::collect().and_then(|r| {
            serde_json::to_writer_pretty(std::io::stdout(), &r).map_err(|e| e.to_string())?;
            println!();
            Ok(())
        }),
        Cmd::Status => status(&cli),
        Cmd::Uninstall => {
            for n in service::uninstall() {
                println!("{n}");
            }
            println!("Done. Revoke the device in the dashboard if you have not already.");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn enrol(cli: &Cli, server: &str, pin: &str, token: &str) -> Result<(), String> {
    let pin = pin.trim();
    let pin = if pin.is_empty() || pin.starts_with("sha256//") {
        pin.to_string()
    } else {
        format!("sha256//{pin}")
    };
    let client = client::Client::new(server, &pin)?;
    let req = EnrolRequest {
        token,
        hostname: inventory::system::hostname(),
        machine_id: inventory::system::machine_id(std::path::Path::new("/")),
        agent_version: env!("CARGO_PKG_VERSION"),
    };
    let reply: EnrolReply = client
        .post("/api/agent/enrol", None, &req)
        .map_err(|e| e.to_string())?;
    config::save_config(
        &cli.config,
        &config::Config {
            server: server.trim_end_matches('/').to_string(),
            pin,
        },
    )?;
    config::save_credentials(
        &cli.credentials,
        &config::Credentials {
            device_id: reply.device_id.clone(),
            device_key: reply.device_key,
        },
    )?;
    println!("Enrolled as device {}.", reply.device_id);
    Ok(())
}

fn connect(cli: &Cli) -> Result<(client::Client, String), String> {
    let cfg = config::load_config(&cli.config)?;
    let creds = config::load_credentials(&cli.credentials)?;
    let bearer = format!("{}.{}", creds.device_id, creds.device_key);
    Ok((client::Client::new(&cfg.server, &cfg.pin)?, bearer))
}

fn send_report(client: &client::Client, bearer: &str) -> Result<ReportReply, client::Error> {
    let report = inventory::collect().map_err(client::Error::Other)?;
    client.post("/api/agent/report", Some(bearer), &report)
}

fn report_once(cli: &Cli) -> Result<ReportReply, String> {
    let (client, bearer) = connect(cli)?;
    send_report(&client, &bearer).map_err(|e| e.to_string())
}

fn status(cli: &Cli) -> Result<(), String> {
    let cfg = config::load_config(&cli.config)?;
    let creds = config::load_credentials(&cli.credentials)?;
    println!("server:    {}", cfg.server);
    println!(
        "pin:       {}",
        if cfg.pin.is_empty() {
            "(public CA)"
        } else {
            &cfg.pin
        }
    );
    println!("device id: {}", creds.device_id);
    println!("service:   {:?}", service::detect_init());
    let r = report_once(cli)?;
    println!(
        "connection ok; {} findings; report interval {} minutes",
        r.findings.unwrap_or(0),
        r.interval_minutes
    );
    Ok(())
}

/// A pseudo-random number, good enough to spread devices' check-ins.
fn jitter(max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut x = u64::from(nanos) ^ (u64::from(std::process::id()) << 32);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x % max
}

fn run_forever(cli: &Cli) -> Result<(), String> {
    let (client, bearer) = connect(cli)?;
    // Spread devices out after a power cut brings them all up at once.
    std::thread::sleep(Duration::from_secs(jitter(60)));
    let mut interval = 360u64;
    let mut failures = 0u32;
    loop {
        let wait_minutes = match send_report(&client, &bearer) {
            Ok(r) => {
                failures = 0;
                interval = r.interval_minutes.clamp(5, 7 * 24 * 60);
                eprintln!(
                    "reported: {} findings, next in about {interval} minutes",
                    r.findings.unwrap_or(0)
                );
                interval
            }
            Err(client::Error::Unauthorized(m)) => {
                eprintln!("server refused this device ({m}). Re-enrol it or remove the agent.");
                interval
            }
            Err(e) => {
                failures += 1;
                // 1, 2, 4, 8 ... minutes, never longer than the normal interval.
                let backoff = (1u64 << failures.min(10)).min(interval);
                eprintln!("report failed: {e}; retrying in {backoff} minutes");
                backoff
            }
        };
        let secs = wait_minutes * 60;
        std::thread::sleep(Duration::from_secs(secs + jitter(secs / 10 + 1)));
    }
}
