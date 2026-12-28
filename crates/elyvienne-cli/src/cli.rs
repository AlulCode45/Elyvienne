use clap::{Parser, Subcommand, ValueEnum};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::DEFAULT_CHUNK_SIZE;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "elyvienne",
    version,
    about = "Elyvienne cryptographic CLI for .enc resource encryption and inspection"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyKind {
    Master,
    Kek,
    Ed25519,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CliAlgorithm {
    Aes256gcm,
    Chacha20,
}

impl From<CliAlgorithm> for Algorithm {
    fn from(val: CliAlgorithm) -> Self {
        match val {
            CliAlgorithm::Aes256gcm => Algorithm::Aes256Gcm,
            CliAlgorithm::Chacha20 => Algorithm::ChaCha20Poly1305,
        }
    }
}

#[derive(Subcommand)]
pub enum Commands {
    /// Generate a cryptographic key (master, kek, or ed25519)
    Keygen {
        #[arg(long, value_enum)]
        kind: KeyKind,
    },
    /// Encrypt a file or directory of website resources into .enc format
    Encrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        kek_hex: Option<String>,
        #[arg(long)]
        core_url: Option<String>,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        key_version: Option<KeyVersion>,
        #[arg(long)]
        resource_id: Option<String>,
        #[arg(long)]
        content_type: Option<String>,
        #[arg(long, value_enum, default_value_t = CliAlgorithm::Aes256gcm)]
        algorithm: CliAlgorithm,
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
        /// Bundle encrypted .enc files directly into a .zip archive at --output
        #[arg(long, default_value_t = false)]
        zip: bool,
    },
    /// Re-encrypt .enc file(s) in memory from an old KEK to a new KEK/key_version
    Reencrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        old_kek_hex: String,
        #[arg(long)]
        new_kek_hex: String,
        #[arg(long)]
        new_key_version: KeyVersion,
        #[arg(long, value_enum)]
        algorithm: Option<CliAlgorithm>,
        #[arg(long)]
        chunk_size: Option<u32>,
        /// Bundle re-encrypted .enc files directly into a .zip archive at --output
        #[arg(long, default_value_t = false)]
        zip: bool,
    },
    /// Inspect an .enc file header without decrypting
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
    /// Verify an .enc file in memory using the client KEK (writes no plaintext to disk)
    Verify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        kek_hex: String,
    },
}
