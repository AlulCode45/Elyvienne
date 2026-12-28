use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "elyvienne-fuse",
    version,
    about = "Read-only virtual filesystem mounting encrypted .enc directories in memory"
)]
pub struct FuseCliArgs {
    #[arg(long)]
    pub storage_root: PathBuf,

    #[arg(long)]
    pub mountpoint: PathBuf,

    #[arg(long)]
    pub core_url: String,

    #[arg(long)]
    pub client_id: String,

    #[arg(long)]
    pub agent_signing_key_hex: String,

    #[arg(long)]
    pub core_public_key_hex: String,

    #[arg(long)]
    pub ca_cert: Option<PathBuf>,

    #[arg(long)]
    pub client_identity_pem: Option<PathBuf>,

    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u64,

    #[arg(long, default_value_t = 15)]
    pub cache_ttl_secs: i64,

    #[arg(long, default_value_t = 1024)]
    pub cache_capacity: usize,

    #[arg(long, default_value_t = false)]
    pub disable_sse: bool,

    #[arg(long, default_value_t = false)]
    pub allow_other: bool,

    /// Scan and validate .enc headers without mounting kernel FUSE
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
}
