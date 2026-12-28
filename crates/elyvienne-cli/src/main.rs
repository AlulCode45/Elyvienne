mod archive;
mod cli;
mod commands;
mod core_api;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { kind } => commands::keygen::run(kind),
        Commands::Encrypt {
            input,
            output,
            client_id,
            kek_hex,
            core_url,
            admin_token,
            key_version,
            resource_id,
            content_type,
            algorithm,
            chunk_size,
            zip,
        } => commands::encrypt::run(
            input,
            output,
            client_id,
            kek_hex,
            core_url,
            admin_token,
            key_version,
            resource_id,
            content_type,
            algorithm,
            chunk_size,
            zip,
        ),
        Commands::Reencrypt {
            input,
            output,
            old_kek_hex,
            new_kek_hex,
            new_key_version,
            algorithm,
            chunk_size,
            zip,
        } => commands::reencrypt::run(
            input,
            output,
            old_kek_hex,
            new_kek_hex,
            new_key_version,
            algorithm,
            chunk_size,
            zip,
        ),
        Commands::Inspect { input } => commands::inspect::run_inspect(input),
        Commands::Verify { input, kek_hex } => commands::inspect::run_verify(input, kek_hex),
    }
}
