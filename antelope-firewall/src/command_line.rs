use clap::Parser;

/// Firewall for the Antelope Blockchain ecosystem.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Path to config file.
    #[arg(short, long, default_value_t = String::from("/etc/antelope-firewall/config.toml"))]
    pub config: String,

    /// Seconds to wait for open connections to finish after SIGTERM or
    /// Ctrl-C. Keep it below the orchestrator's termination grace period.
    #[arg(long, default_value_t = 25)]
    pub drain_timeout_seconds: u64,
}
