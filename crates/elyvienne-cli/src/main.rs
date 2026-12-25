use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::{
    ClientKek, DEFAULT_CHUNK_SIZE, EncHeader, EncryptParams, InMemoryDecryptor, MasterKey,
    SigningKeyPair, encrypt_reader,
};
use serde_json::json;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "elyvienne",
    version,
    about = "Elyvienne cryptographic CLI for .enc resource encryption and inspection"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyKind {
    Master,
    Kek,
    Ed25519,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAlgorithm {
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
enum Commands {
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
        kek_hex: String,
        #[arg(long, default_value_t = 1)]
        key_version: KeyVersion,
        #[arg(long)]
        resource_id: Option<String>,
        #[arg(long)]
        content_type: Option<String>,
        #[arg(long, value_enum, default_value_t = CliAlgorithm::Aes256gcm)]
        algorithm: CliAlgorithm,
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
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

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { kind } => match kind {
            KeyKind::Master => {
                let key = MasterKey::generate();
                println!("{}", hex::encode(key.as_bytes()));
            }
            KeyKind::Kek => {
                let key = ClientKek::generate();
                println!("{}", hex::encode(key.as_bytes()));
            }
            KeyKind::Ed25519 => {
                let kp = SigningKeyPair::generate();
                let out = json!({
                    "secret_hex": hex::encode(*kp.secret_bytes()),
                    "public_hex": hex::encode(kp.public_key_bytes()),
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
        },
        Commands::Encrypt {
            input,
            output,
            client_id,
            kek_hex,
            key_version,
            resource_id,
            content_type,
            algorithm,
            chunk_size,
        } => {
            let kek = ClientKek::from_hex(&kek_hex).context("invalid --kek-hex")?;
            let algo: Algorithm = algorithm.into();

            if input.is_file() {
                let res_id = resource_id.unwrap_or_else(|| {
                    let name = input
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("resource");
                    format!("/{name}")
                });
                let ct = content_type.unwrap_or_else(|| detect_mime(&input));
                encrypt_single_file(
                    &input,
                    &output,
                    &kek,
                    EncryptParams {
                        client_id,
                        resource_id: res_id,
                        content_type: ct,
                        key_version,
                        algorithm: algo,
                        chunk_size,
                    },
                )?;
                println!("Encrypted {} -> {}", input.display(), output.display());
            } else if input.is_dir() {
                if resource_id.is_some() || content_type.is_some() {
                    bail!(
                        "--resource-id and --content-type cannot be set when --input is a directory"
                    );
                }
                let count = encrypt_directory(
                    &input,
                    &input,
                    &output,
                    &kek,
                    &client_id,
                    key_version,
                    algo,
                    chunk_size,
                )?;
                println!(
                    "Encrypted {count} file(s) from {} -> {}",
                    input.display(),
                    output.display()
                );
            } else {
                bail!("input path does not exist: {}", input.display());
            }
        }
        Commands::Inspect { input } => {
            let file = File::open(&input)
                .with_context(|| format!("failed to open {}", input.display()))?;
            let mut reader = BufReader::new(file);
            let (header, raw) = EncHeader::decode(&mut reader)?;
            let out = json!({
                "format_version": header.format_version,
                "algorithm": header.algorithm.to_string(),
                "flags": header.flags,
                "key_version": header.key_version,
                "chunk_size": header.chunk_size,
                "chunk_count": header.chunk_count(),
                "plaintext_size": header.plaintext_size,
                "header_bytes": raw.len(),
                "expected_enc_size": header.expected_total_size(raw.len()),
                "base_nonce_hex": hex::encode(header.base_nonce),
                "client_id": header.client_id,
                "resource_id": header.resource_id,
                "content_type": header.content_type,
                "wrapped_dek_hex": hex::encode(header.wrapped_dek),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Verify { input, kek_hex } => {
            let kek = ClientKek::from_hex(&kek_hex).context("invalid --kek-hex")?;
            let file = File::open(&input)
                .with_context(|| format!("failed to open {}", input.display()))?;
            let mut reader = BufReader::new(file);
            let (header, raw) = EncHeader::decode(&mut reader)?;
            let dek = kek.unwrap_dek(&header.wrapped_dek)?;
            let plaintext_size = header.plaintext_size;
            let resource_id = header.resource_id.clone();
            let decryptor = InMemoryDecryptor::new(header, &raw, dek);
            let verified_bytes = decryptor.decrypt_stream(&mut reader, &mut std::io::sink())?;
            if verified_bytes != plaintext_size {
                bail!(
                    "verified byte count mismatch: expected {plaintext_size}, got {verified_bytes}"
                );
            }
            println!("OK: {resource_id} ({verified_bytes} bytes verified in memory)");
        }
    }

    Ok(())
}

fn detect_mime(path: &Path) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

fn encrypt_single_file(
    src: &Path,
    dst: &Path,
    kek: &ClientKek,
    params: EncryptParams,
) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::metadata(src)?;
    let mut reader = BufReader::new(File::open(src)?);
    let mut writer = BufWriter::new(File::create(dst)?);
    encrypt_reader(&mut reader, meta.len(), &mut writer, kek, &params)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encrypt_directory(
    root: &Path,
    current: &Path,
    out_root: &Path,
    kek: &ClientKek,
    client_id: &str,
    key_version: KeyVersion,
    algorithm: Algorithm,
    chunk_size: u32,
) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            count += encrypt_directory(
                root,
                &path,
                out_root,
                kek,
                client_id,
                key_version,
                algorithm,
                chunk_size,
            )?;
        } else if path.is_file() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == ".DS_Store")
            {
                continue;
            }
            let rel = path.strip_prefix(root)?;
            let rel_unix = rel
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let resource_id = format!("/{rel_unix}");

            let mut dst_name = rel.file_name().context("missing filename")?.to_os_string();
            dst_name.push(".enc");
            let dst_path = match rel.parent() {
                Some(p) if !p.as_os_str().is_empty() => out_root.join(p).join(dst_name),
                _ => out_root.join(dst_name),
            };

            let params = EncryptParams {
                client_id: client_id.to_string(),
                resource_id,
                content_type: detect_mime(&path),
                key_version,
                algorithm,
                chunk_size,
            };
            encrypt_single_file(&path, &dst_path, kek, params)?;
            count += 1;
        }
    }
    Ok(count)
}
